package core

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The module-graph go list runs in the same untrusted checkout as goListCmd, so it must carry
// the same pins. Both are built by pinnedGoList; this asserts the command goModuleEdges runs.
func TestModuleEdgesCmdIsPinned(t *testing.T) {
	t.Setenv("GOWORK", "/evil/go.work")
	t.Setenv("GOFLAGS", "-mod=mod")

	cmd := moduleEdgesCmd(context.Background(), "/some/checkout", [3]string{"windows", "amd64", "1"})

	if !slices.Contains(cmd.Args, "-mod=readonly") {
		t.Errorf("args %v lack -mod=readonly", cmd.Args)
	}

	if got, _ := effectiveEnv(cmd.Env, "GOWORK"); got != "off" {
		t.Errorf("GOWORK = %q, want off", got)
	}

	for k, want := range map[string]string{"GOOS": "windows", "GOARCH": "amd64", "CGO_ENABLED": "1"} {
		if got, _ := effectiveEnv(cmd.Env, k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}

	if cmd.Dir != "/some/checkout" {
		t.Errorf("Dir = %q", cmd.Dir)
	}

	if !slices.Contains(cmd.Args, `{{.ImportPath}}|{{with .Module}}{{.Path}}{{end}}|{{join .Imports " "}}`) {
		t.Errorf("args %v lack the module-edge template", cmd.Args)
	}
}

// govulncheck hands its env to packages.Load, which runs go list: it needs the same pins.
func TestGovulncheckEnvIsPinned(t *testing.T) {
	t.Setenv("GOWORK", "/evil/go.work")
	t.Setenv("GOFLAGS", "-mod=mod -tags=x")

	env := govulncheckEnv("1.22.0", "linux", "arm64", "0")

	if got, _ := effectiveEnv(env, "GOWORK"); got != "off" {
		t.Errorf("GOWORK = %q, want off", got)
	}

	flags, _ := effectiveEnv(env, "GOFLAGS")
	if !strings.HasSuffix(flags, "-mod=readonly") {
		t.Errorf("GOFLAGS = %q, want -mod=readonly last so it beats an ambient -mod", flags)
	}

	if !strings.Contains(flags, "-tags=x") {
		t.Errorf("GOFLAGS = %q dropped the ambient flags", flags)
	}

	for k, want := range map[string]string{"GOOS": "linux", "GOARCH": "arm64", "CGO_ENABLED": "0", "GOVERSION": "go1.22.0"} {
		if got, _ := effectiveEnv(env, k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A go.work above the checkout redirects example.com/b to a hostile copy. goModuleEdges must
// ignore it and follow the checkout's own go.mod, even with GOWORK and GOFLAGS set in the
// ambient environment. Hermetic: local replaces only, no network.
func TestGoModuleEdgesIgnoresGoWork(t *testing.T) {
	root := t.TempDir()

	writeTestFile(t, filepath.Join(root, "go.work"),
		"go 1.21\n\nuse ./a\n\nreplace example.com/b => ./evil\n")
	writeTestFile(t, filepath.Join(root, "a", "go.mod"),
		"module example.com/a\n\ngo 1.21\n\nrequire (\n\texample.com/b v0.0.0\n\texample.com/c v0.0.0\n)\n\n"+
			"replace example.com/b => ../good\n\nreplace example.com/c => ../c\n")
	writeTestFile(t, filepath.Join(root, "a", "a.go"), "package a\n\nimport _ \"example.com/b\"\n")
	writeTestFile(t, filepath.Join(root, "good", "go.mod"),
		"module example.com/b\n\ngo 1.21\n\nrequire example.com/c v0.0.0\n\nreplace example.com/c => ../c\n")
	writeTestFile(t, filepath.Join(root, "good", "b.go"), "package b\n\nimport _ \"example.com/c\"\n")
	writeTestFile(t, filepath.Join(root, "c", "go.mod"), "module example.com/c\n\ngo 1.21\n")
	writeTestFile(t, filepath.Join(root, "c", "c.go"), "package c\n")
	writeTestFile(t, filepath.Join(root, "evil", "go.mod"), "module example.com/b\n\ngo 1.21\n")
	writeTestFile(t, filepath.Join(root, "evil", "b.go"), "package b\n")

	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOPROXY", "off")

	before, err := os.ReadFile(filepath.Join(root, "a", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}

	edges, err := goModuleEdges(filepath.Join(root, "a"))
	if err != nil {
		t.Fatalf("goModuleEdges: %v", err)
	}

	if !slices.Contains(edges["example.com/b"], "example.com/c") {
		t.Errorf("edges = %v: the go.work replace of example.com/b was followed, want b -> c from the checkout's own go.mod", edges)
	}

	after, err := os.ReadFile(filepath.Join(root, "a", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}

	if string(before) != string(after) {
		t.Errorf("go.mod was rewritten:\n%s", after)
	}
}
