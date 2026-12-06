package core

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

// EcosystemGo is OSV's name for Go modules (and the standard library, as package "stdlib").
const EcosystemGo = "Go"

// GoStdlib is the standard library as OSV names it.
const GoStdlib = "stdlib"

var (
	goDirectiveRe = regexp.MustCompile(`^go\s+(\d+\.\d+(?:\.\d+)?)`)
	goToolchainRe = regexp.MustCompile(`^toolchain\s+go(\d+\.\d+(?:\.\d+)?)`)
)

// goPlatforms are the GOOS/GOARCH/cgo combinations go list is asked about. A file can be
// compiled in only on some (build tags), so what ships is the union - never just the
// platform picard happens to run on, which could leave a vulnerable package out.
var goPlatforms = [][3]string{
	{"linux", "amd64", "1"}, {"linux", "amd64", "0"}, {"linux", "arm64", "1"},
	{"darwin", "arm64", "1"}, {"windows", "amd64", "1"},
}

// goListCmd is `go list -deps` for one platform, run in the scanned directory. That
// directory is untrusted, so the command is pinned: -mod=readonly on the command line beats
// any GOFLAGS, and later env entries beat the ambient ones.
func goListCmd(ctx context.Context, dir string, p [3]string) *exec.Cmd {
	return pinnedGoList(ctx, dir, p, "{{.ImportPath}} {{with .Module}}{{.Path}}{{end}}")
}

var (
	// goCommand is the go binary; a variable so tests can substitute a stub.
	goCommand = "go"

	// goListTimeout bounds one platform's go list. Five minutes: a cold run on a large module
	// graph may legitimately download modules and a newer toolchain, which takes a minute or
	// two on a slow runner, but a run past this is a hung network or a pathological module and
	// must not stall the scan (and the CI job) for ever. Tests lower it.
	goListTimeout = 5 * time.Minute

	// goListWaitDelay is how long Output waits for the output pipes to close after the process
	// is killed. Killing go leaves its children (a toolchain download, git) alive on some
	// platforms and they hold the pipes open, so without this Output would block past the
	// deadline until they exit.
	goListWaitDelay = 5 * time.Second
)

// maxGoStderr caps how much of go's stderr is added to an error.
const maxGoStderr = 400

// pinnedGoList is the one place a `go list -deps` of the untrusted checkout is built, for
// every caller, so the pins cannot drift apart: goListCmd and goModuleEdges both use it.
func pinnedGoList(ctx context.Context, dir string, p [3]string, format string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, goCommand, "list", "-mod=readonly", "-deps", "-f", format, "./...")
	cmd.Dir = dir
	cmd.Env = pinnedGoEnv(p[0], p[1], p[2])
	cmd.WaitDelay = goListWaitDelay

	return cmd
}

// runGoList runs one platform's go list under goListTimeout and returns its stdout. A failure
// is an error naming the platform and, when go printed one, why: stderr is scrubbed (it can
// echo text from the checkout) and capped. A timeout says so, so it is never mistaken for an
// empty answer.
func runGoList(build func(context.Context, string, [3]string) *exec.Cmd, dir string, p [3]string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), goListTimeout)
	defer cancel()

	out, err := build(ctx, dir, p).Output()
	if err == nil {
		return out, nil
	}

	if ctx.Err() != nil {
		return nil, fmt.Errorf("go list -deps (%s/%s) timed out after %s", p[0], p[1], goListTimeout)
	}

	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if msg := goStderr(exit.Stderr); msg != "" {
			return nil, fmt.Errorf("go list -deps (%s/%s): %w: %s", p[0], p[1], err, msg)
		}
	}

	return nil, fmt.Errorf("go list -deps (%s/%s): %w", p[0], p[1], err)
}

// goStderr is go's stderr made safe for a log line: control characters scrubbed, trimmed, cut.
func goStderr(b []byte) string {
	s := strings.TrimSpace(scrub(string(b)))

	if len(s) > maxGoStderr {
		s = strings.ToValidUTF8(s[:maxGoStderr], "") + "…"
	}

	return s
}

// pinnedGoEnv is the environment for any go tooling run on the untrusted checkout, for one
// platform. Later entries beat the ambient ones.
func pinnedGoEnv(goos, goarch, cgo string) []string {
	return append(os.Environ(),
		"GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED="+cgo,
		"GOWORK=off", // ignore a go.work in or above the checkout
		// GOTOOLCHAIN is left alone: pinning it to local makes go list fail on every repo
		// that needs a newer Go than the installed one, which is common.
	)
}

// goListDeps lists what the non-test build compiles in across goPlatforms - modules and
// import paths - or an error when the go command can't tell. A variable so tests can stand
// in for it.
var goListDeps = func(dir string) (modules, packages []string, err error) {
	type result struct {
		out []byte
		err error
	}

	results := make([]result, len(goPlatforms))

	var wg sync.WaitGroup

	for i, p := range goPlatforms {
		wg.Add(1)

		go func() {
			defer wg.Done()

			out, err := runGoList(goListCmd, dir, p)
			results[i] = result{out, err}
		}()
	}

	wg.Wait()

	for _, r := range results {
		if r.err != nil {
			return nil, nil, r.err
		}

		for _, line := range strings.Split(string(r.out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}

			packages = append(packages, fields[0])

			if len(fields) > 1 {
				modules = append(modules, fields[1])
			}
		}
	}

	return mergeNames(nil, modules), mergeNames(nil, packages), nil
}

// ReadGoMod reads a go.mod as a Lock: every required module at its version (Go's minimal
// version selection makes go.mod the build list), plus the standard library at the version
// the go or toolchain line names.
//
// go.mod has no dependency edges, so what ships comes from the source in srcDir instead:
// the modules `go list -deps ./...` compiles into the non-test build are Direct, the rest
// (test-only, tools, unused) DevDirect. Without a go command that can answer, every module
// counts as shipped.
func ReadGoMod(path, srcDir string) (*Lock, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	defer f.Close()

	lock := &Lock{Ecosystem: EcosystemGo, Packages: map[string]*Package{}}
	replaced := map[string][2]string{} // module -> replacement path, version ("" for a local path)

	var (
		block string
		goVer string
		tool  string
	)

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Comments, including "// indirect": whether a module ships is decided from the source.
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}

		if line == "" {
			continue
		}

		if line == ")" {
			block = ""

			continue
		}

		if fields := strings.Fields(line); len(fields) == 2 && fields[1] == "(" {
			block = fields[0]

			continue
		}

		directive, rest := block, line
		if block == "" {
			directive, rest, _ = strings.Cut(line, " ")
		}

		switch directive {
		case "module":
			lock.Project = cleanName(strings.Trim(strings.TrimSpace(rest), `"`))
		case "go":
			if m := goDirectiveRe.FindStringSubmatch("go " + rest); m != nil {
				goVer = m[1]
			}
		case "toolchain":
			if m := goToolchainRe.FindStringSubmatch("toolchain " + rest); m != nil {
				tool = m[1]
			}
		case "require":
			if fields := strings.Fields(rest); len(fields) >= 2 {
				lock.Packages[fields[0]] = &Package{Name: fields[0], Version: fields[1], Variants: []Variant{{Version: fields[1]}}}
			}
		case "replace":
			from, to, ok := strings.Cut(rest, "=>")
			if !ok {
				continue
			}

			src, dst := strings.Fields(from), strings.Fields(to)
			if len(src) == 0 || len(dst) == 0 {
				continue
			}

			version := ""
			if len(dst) > 1 {
				version = dst[1]
			}

			replaced[src[0]] = [2]string{dst[0], version}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	applyReplaces(lock, replaced)

	if lock.Project == "" {
		lock.Project = cleanName(filepath.Base(srcDir))
	}

	// The go line is the minimum the module needs; the toolchain line, when present, what
	// it's built with. Either way the Go that actually builds it may be newer.
	if v := firstNonEmpty(tool, goVer); v != "" {
		if strings.Count(v, ".") == 1 {
			v += ".0"
		}

		lock.Packages[GoStdlib] = &Package{Name: GoStdlib, Version: v, Variants: []Variant{{Version: v}}}
	}

	all := make([]string, 0, len(lock.Packages))
	for name := range lock.Packages {
		all = append(all, name)
	}

	sort.Strings(all)

	built, packages, err := goListDeps(srcDir)
	if err != nil {
		log.Warn().Err(err).Msg("can't tell which Go modules the build compiles in - counting every required module as shipped")

		lock.Direct = all

		return lock, nil
	}

	lock.Compiled = map[string]bool{}
	for _, p := range packages {
		lock.Compiled[p] = true
	}

	compiled := map[string]bool{GoStdlib: true}
	for _, m := range built {
		compiled[m] = true
	}

	for _, name := range all {
		if compiled[name] {
			lock.Direct = append(lock.Direct, name)
		} else {
			lock.DevDirect = append(lock.DevDirect, name)
		}
	}

	return lock, nil
}

// applyReplaces swaps replaced modules for what's actually built: another module at its
// version, or - for a local directory - nothing to look up.
func applyReplaces(lock *Lock, replaced map[string][2]string) {
	for from, to := range replaced {
		pkg, ok := lock.Packages[from]
		if !ok {
			continue
		}

		delete(lock.Packages, from)

		if to[1] == "" { // a local path
			continue
		}

		pkg.Name, pkg.Version, pkg.Variants = to[0], to[1], []Variant{{Version: to[1]}}
		lock.Packages[to[0]] = pkg
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}

	return ""
}

var goImportRe = regexp.MustCompile(`^\s*(?:import\s+)?(?:[\w.]+\s+)?"([^"]+)"`)

// ScanGoImports finds the modules the project's own non-test Go code imports: each import
// path is attributed to the locked module that is its longest prefix.
func ScanGoImports(root string, lock *Lock) (map[string]bool, error) {
	paths, err := ScanGoImportPaths(root, lock)

	imported := map[string]bool{}
	for m := range paths {
		imported[m] = true
	}

	return imported, err
}

// ScanGoImportPaths is ScanGoImports with the import paths the code uses from each module.
func ScanGoImportPaths(root string, lock *Lock) (map[string][]string, error) {
	modules := make([]string, 0, len(lock.Packages))
	for name := range lock.Packages {
		if name != GoStdlib {
			modules = append(modules, name)
		}
	}

	// Longest first, so golang.org/x/net/http2 beats golang.org/x/net.
	sort.Slice(modules, func(i, j int) bool { return len(modules[i]) > len(modules[j]) })

	imported := map[string][]string{}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if path != root && (skipDirs[d.Name()] || d.Name() == "vendor" || d.Name() == "testdata" ||
				strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}

			return nil
		}

		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		inBlock := false

		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)

			switch {
			case strings.HasPrefix(trimmed, "import ("):
				inBlock = true

				continue
			case inBlock && trimmed == ")":
				inBlock = false

				continue
			case !inBlock && !strings.HasPrefix(trimmed, "import "):
				continue
			}

			m := goImportRe.FindStringSubmatch(trimmed)
			if m == nil {
				continue
			}

			for _, mod := range modules {
				if m[1] == mod || strings.HasPrefix(m[1], mod+"/") {
					if !slices.Contains(imported[mod], m[1]) {
						imported[mod] = append(imported[mod], m[1])
					}

					break
				}
			}
		}

		return nil
	})

	return imported, err
}

// moduleEdgesCmd is the pinned `go list -deps` goModuleEdges runs for one platform.
func moduleEdgesCmd(ctx context.Context, dir string, p [3]string) *exec.Cmd {
	return pinnedGoList(ctx, dir, p, `{{.ImportPath}}|{{with .Module}}{{.Path}}{{end}}|{{join .Imports " "}}`)
}

// goModuleEdges lists which module imports which among the packages the non-test build
// compiles in, taking the union across goPlatforms (a build tag can add an edge on one
// platform only). The standard library is left out. A variable so tests can stand in for it.
var goModuleEdges = func(dir string) (map[string][]string, error) {
	type result struct {
		out []byte
		err error
	}

	results := make([]result, len(goPlatforms))

	var wg sync.WaitGroup

	for i, p := range goPlatforms {
		wg.Add(1)

		go func() {
			defer wg.Done()

			out, err := runGoList(moduleEdgesCmd, dir, p)
			results[i] = result{out, err}
		}()
	}

	wg.Wait()

	edges := map[string]map[string]bool{}

	for _, r := range results {
		if r.err != nil {
			return nil, r.err
		}

		moduleOf := map[string]string{}
		imports := map[string][]string{}

		for _, line := range strings.Split(string(r.out), "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), "|", 3)
			if len(parts) != 3 {
				continue
			}

			moduleOf[parts[0]] = parts[1]
			imports[parts[0]] = strings.Fields(parts[2])
		}

		for pkg, imported := range imports {
			from := moduleOf[pkg]
			if from == "" {
				continue
			}

			for _, imp := range imported {
				if to := moduleOf[imp]; to != "" && to != from {
					if edges[from] == nil {
						edges[from] = map[string]bool{}
					}

					edges[from][to] = true
				}
			}
		}
	}

	out := map[string][]string{}

	for from, tos := range edges {
		for to := range tos {
			out[from] = append(out[from], to)
		}

		sort.Strings(out[from])
	}

	return out, nil
}

// ApplyGoEdges gives each module in the lock the modules it imports, so Closure follows the
// real build graph (go.mod itself records no edges).
func ApplyGoEdges(lock *Lock, edges map[string][]string) {
	for from, tos := range edges {
		if pkg := lock.Packages[from]; pkg != nil {
			pkg.Deps = tos
		}
	}
}

// CompiledPackages counts the packages of a module the build compiles in.
func (l *Lock) CompiledPackages(module string) int {
	n := 0

	for path := range l.Compiled {
		if path == module || strings.HasPrefix(path, module+"/") {
			n++
		}
	}

	return n
}
