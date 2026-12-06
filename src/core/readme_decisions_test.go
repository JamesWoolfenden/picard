package core

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func readmeSection(t *testing.T, heading string) string {
	t.Helper()

	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}

	text := strings.ReplaceAll(string(raw), "\r\n", "\n")

	_, rest, ok := strings.Cut(text, heading)
	if !ok {
		t.Fatalf("README has no %q section", heading)
	}

	section, _, _ := strings.Cut(rest, "\n## ")

	return section
}

func yamlTags(typ reflect.Type) []string {
	var tags []string

	for i := 0; i < typ.NumField(); i++ {
		tag, _, _ := strings.Cut(typ.Field(i).Tag.Get("yaml"), ",")
		if tag != "" {
			tags = append(tags, tag)
		}
	}

	return tags
}

// The README documents the decisions block: every field by its yaml name, and an example
// that picard.yaml's own reader accepts, so the example cannot rot.
func TestReadmeDecisionsBlockIsDocumentedAndItsExampleParses(t *testing.T) {
	section := readmeSection(t, "### The `decisions` block")
	section, _, _ = strings.Cut(section, "\n### ")

	for _, typ := range []reflect.Type{reflect.TypeOf(Decision{}), reflect.TypeOf(Baseline{})} {
		for _, tag := range yamlTags(typ) {
			if !strings.Contains(section, "`"+tag+"`") {
				t.Errorf("README's decisions section does not name the yaml field `%s`", tag)
			}
		}
	}

	for _, want := range []string{"`keep`", "`defer`", "`replace`", "`remove`", "never stale", "`scan`", "`dependabot`"} {
		if !strings.Contains(section, want) {
			t.Errorf("README's decisions section does not mention %s", want)
		}
	}

	_, after, ok := strings.Cut(section, "```yaml\n")
	if !ok {
		t.Fatal("README's decisions section has no yaml example")
	}

	example, _, _ := strings.Cut(after, "```")

	path := filepath.Join(t.TempDir(), "picard.yaml")
	if err := os.WriteFile(path, []byte(example), 0o600); err != nil {
		t.Fatal(err)
	}

	d, err := ReadDeployment(path)
	if err != nil {
		t.Fatalf("the README's decisions example does not read: %v", err)
	}

	if len(d.Decisions) != 1 || d.Decisions[0].Baseline == nil || d.Decisions[0].Baseline.Packages != 5 {
		t.Fatalf("the README's decisions example did not decode as written: %+v", d.Decisions)
	}
}

// Every flag of the surface command in main.go, and its aliases, appears in the README's
// Surface section, so a new flag cannot go undocumented.
func TestReadmeSurfaceSectionDocumentsEverySurfaceFlag(t *testing.T) {
	fset := token.NewFileSet()

	file, err := parser.ParseFile(fset, "../../main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}

	str := func(e ast.Expr) string {
		if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			s, _ := strconv.Unquote(lit.Value)

			return s
		}

		return ""
	}

	field := func(lit *ast.CompositeLit, name string) ast.Expr {
		for _, el := range lit.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if id, ok := kv.Key.(*ast.Ident); ok && id.Name == name {
					return kv.Value
				}
			}
		}

		return nil
	}

	var flags, aliases []string

	ast.Inspect(file, func(n ast.Node) bool {
		cmd, ok := n.(*ast.CompositeLit)
		if !ok || field(cmd, "Name") == nil || str(field(cmd, "Name")) != "surface" || field(cmd, "Flags") == nil {
			return true
		}

		for _, a := range field(cmd, "Aliases").(*ast.CompositeLit).Elts {
			aliases = append(aliases, "picard "+str(a))
		}

		ast.Inspect(field(cmd, "Flags"), func(n ast.Node) bool {
			if f, ok := n.(*ast.CompositeLit); ok && field(f, "Name") != nil {
				flags = append(flags, "--"+str(field(f, "Name")))

				if as, ok := field(f, "Aliases").(*ast.CompositeLit); ok {
					for _, a := range as.Elts {
						flags = append(flags, "-"+str(a))
					}
				}
			}

			return true
		})

		return false
	})

	if len(flags) < 9 {
		t.Fatalf("found only %v in main.go's surface command; the parse is wrong", flags)
	}

	section := readmeSection(t, "## Surface: what each dependency costs")

	for _, want := range append(flags, aliases...) {
		if !strings.Contains(section, "`"+want+"`") {
			t.Errorf("README's Surface section does not document %s", want)
		}
	}
}
