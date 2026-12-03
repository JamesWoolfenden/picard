package core

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/rs/zerolog/log"
)

// SurfaceOptions configures a surface analysis.
type SurfaceOptions struct {
	Directory string
	LockFile  string
	Coverage  string
	Target    Target
	// History looks up each package's past advisories (network).
	History bool
	OSV     *OSV
	// Decisions are recorded in picard.yaml.
	Decisions []Decision
}

// surfaceLocks are the locks surface reads, in the order it looks for them.
var surfaceLocks = []string{"uv.lock", "package-lock.json", "go.mod"}

const surfaceSupports = "surface supports uv.lock, package-lock.json and go.mod"

// resolveSurfaceLock is the lock surface reads: the one given, else the first of
// surfaceLocks in the directory. A directory with none, or a given lock of a kind scan
// reads but surface does not, is an explicit error naming what was found.
func resolveSurfaceLock(opts SurfaceOptions) (string, error) {
	if opts.LockFile != "" {
		base := filepath.Base(opts.LockFile)

		// Any other name is still read as a uv.lock, so a renamed uv lock keeps working.
		if base != "uv.lock" && isScanOnlyLock(base) {
			return "", fmt.Errorf("%s: %s, and %s is a lock that scan reads but surface does not", opts.LockFile, surfaceSupports, base)
		}

		return opts.LockFile, nil
	}

	var found []string

	for _, name := range surfaceLocks {
		if Exists(filepath.Join(opts.Directory, name)) {
			found = append(found, name)
		}
	}

	var others []string

	for _, name := range LockFiles {
		if !slices.Contains(surfaceLocks, name) && Exists(filepath.Join(opts.Directory, name)) {
			others = append(others, name)
		}
	}

	if len(found) == 0 {
		msg := surfaceSupports + ", found none in " + opts.Directory

		if len(others) > 0 {
			msg += "; found " + strings.Join(others, ", ") + ", which scan reads but surface does not"
		}

		return "", errors.New(msg)
	}

	if skipped := append(found[1:], others...); len(skipped) > 0 {
		log.Warn().Str("surfacing", found[0]).Strs("skipped", skipped).
			Msg("more than one lock file in the directory - surfacing only the first; pass --lock to surface another")
	}

	return filepath.Join(opts.Directory, found[0]), nil
}

// isScanOnlyLock: a lock file name scan reads that surface does not.
func isScanOnlyLock(base string) bool {
	return (slices.Contains(LockFiles, base) && !slices.Contains(surfaceLocks, base)) || IsRequirementsFile(base)
}

// AnalyzeProjectSurface runs the surface analysis against a project directory.
func AnalyzeProjectSurface(opts SurfaceOptions) (*SurfaceReport, error) {
	lockFile, err := resolveSurfaceLock(opts)
	if err != nil {
		return nil, err
	}

	switch filepath.Base(lockFile) {
	case "go.mod":
		return analyzeGoSurface(lockFile, opts)
	case "package-lock.json":
		return analyzeNPMSurface(lockFile, opts)
	}

	lock, err := ReadUVLock(lockFile)
	if err != nil {
		return nil, err
	}

	if opts.Target.Python == "" {
		opts.Target.Python = lock.MinPython
	}

	if opts.Target.Python == "" {
		return nil, fmt.Errorf("%s has no requires-python - pass --python", lockFile)
	}

	imports, err := ScanImports(opts.Directory)
	if err != nil {
		return nil, fmt.Errorf("scanning imports: %w", err)
	}

	site := FindSitePackages(opts.Directory)
	owners := ModuleOwners(site)

	var executed map[string]*ModuleUse
	if opts.Coverage != "" {
		if executed, err = ReadCoverage(opts.Coverage); err != nil {
			return nil, err
		}
	}

	var history map[string][]PastAdvisory

	if opts.History {
		osv := opts.OSV
		if osv == nil {
			osv = NewOSV()
		}

		names := make([]string, 0, len(lock.Packages))
		for n := range lock.Closure(lock.Direct) {
			names = append(names, n)
		}

		sort.Strings(names)

		if history, err = osv.History(EcosystemPyPI, names); err != nil {
			return nil, err
		}
	}

	report := AnalyzeSurface(SurfaceEvidence{
		Lock:      lock,
		Imports:   imports,
		Owners:    owners,
		Commands:  CommandsUsed(opts.Directory, ScriptOwners(site)),
		Executed:  executed,
		History:   history,
		Decisions: opts.Decisions,
	}, opts.Target)

	return &report, nil
}

// analyzeGoSurface is AnalyzeProjectSurface for a go.mod: the modules the project's own
// code imports are its direct dependencies, and the edges between modules come from go
// list, since go.mod records none.
func analyzeGoSurface(lockFile string, opts SurfaceOptions) (*SurfaceReport, error) {
	if opts.Coverage != "" {
		return nil, fmt.Errorf("--coverage is a coverage.py report: it doesn't apply to go.mod")
	}

	lock, err := ReadGoMod(lockFile, opts.Directory)
	if err != nil {
		return nil, err
	}

	edges, err := goModuleEdges(opts.Directory)
	if err != nil {
		return nil, fmt.Errorf("can't build the module graph: %w", err)
	}

	ApplyGoEdges(lock, edges)

	used, err := ScanGoImportPaths(opts.Directory, lock)
	if err != nil {
		return nil, fmt.Errorf("scanning imports: %w", err)
	}

	// Direct: what the production code imports itself and the build compiles in.
	compiled := map[string]bool{}
	for _, m := range lock.Direct {
		compiled[m] = true
	}

	lock.Direct = nil

	for m := range used {
		if compiled[m] {
			lock.Direct = append(lock.Direct, m)
		}
	}

	sort.Strings(lock.Direct)

	var history map[string][]PastAdvisory

	if opts.History {
		osv := opts.OSV
		if osv == nil {
			osv = NewOSV()
		}

		names := make([]string, 0, len(lock.Packages))
		for n := range lock.Closure(lock.Direct) {
			names = append(names, n)
		}

		sort.Strings(names)

		if history, err = osv.History(EcosystemGo, names); err != nil {
			return nil, err
		}
	}

	report := AnalyzeSurface(SurfaceEvidence{Lock: lock, UsedBy: used, History: history, Decisions: opts.Decisions}, opts.Target)

	return &report, nil
}

// analyzeNPMSurface is AnalyzeProjectSurface for a package-lock.json. The lock records the
// edges and the project's own runtime dependencies, so only the imports are scanned.
func analyzeNPMSurface(lockFile string, opts SurfaceOptions) (*SurfaceReport, error) {
	if opts.Coverage != "" {
		return nil, fmt.Errorf("--coverage is a coverage.py report: it doesn't apply to an npm lock")
	}

	lock, err := ReadNPMLock(lockFile)
	if err != nil {
		return nil, err
	}

	imports, err := ScanJSImports(opts.Directory)
	if err != nil {
		return nil, fmt.Errorf("scanning imports: %w", err)
	}

	used := map[string][]string{}

	for spec := range imports.ProductionNames {
		pkg := npmPackageOf(spec)
		used[pkg] = append(used[pkg], spec)
	}

	var history map[string][]PastAdvisory

	if opts.History {
		osv := opts.OSV
		if osv == nil {
			osv = NewOSV()
		}

		names := make([]string, 0, len(lock.Packages))
		for n := range lock.Closure(lock.Direct) {
			names = append(names, n)
		}

		sort.Strings(names)

		if history, err = osv.History(EcosystemNPM, names); err != nil {
			return nil, err
		}
	}

	report := AnalyzeSurface(SurfaceEvidence{Lock: lock, UsedBy: used, History: history, Decisions: opts.Decisions}, opts.Target)

	return &report, nil
}
