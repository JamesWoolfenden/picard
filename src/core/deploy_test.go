package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDescribeOmitsFactsLeftOutOfPicardYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "picard.yaml")
	if err := os.WriteFile(path, []byte("platform: linux\ncontainer: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	d, err := ReadDeployment(path)
	if err != nil {
		t.Fatal(err)
	}

	out := d.Describe()

	for _, key := range []string{"shared_host", "outbound_tls"} {
		if strings.Contains(out, key) {
			t.Errorf("Describe states %q although picard.yaml left it out (must be unknown, not false):\n%s", key, out)
		}
	}

	if !strings.Contains(out, "container: true") {
		t.Errorf("Describe lost the stated container fact:\n%s", out)
	}
}

func TestDescribeOmitsEmptyListsAndStrings(t *testing.T) {
	cases := map[string]struct {
		file string
		gone []string
		kept string
	}{
		"platform only":  {"platform: linux\n", []string{"exposed", "untrusted_input", "notes"}, "platform: linux"},
		"container only": {"container: true\n", []string{"platform", "exposed", "untrusted_input", "notes"}, "container: true"},
		"explicit empty": {"platform: linux\nexposed: []\nuntrusted_input: []\nnotes: \"\"\n", []string{"exposed", "untrusted_input", "notes"}, "platform: linux"},
	}

	for name, c := range cases {
		path := filepath.Join(t.TempDir(), "picard.yaml")
		if err := os.WriteFile(path, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}

		d, err := ReadDeployment(path)
		if err != nil {
			t.Fatal(err)
		}

		out := d.Describe()

		for _, key := range c.gone {
			if strings.Contains(out, key) {
				t.Errorf("%s: Describe states %q although it is empty (must be unknown):\n%s", name, key, out)
			}
		}

		if !strings.Contains(out, c.kept) {
			t.Errorf("%s: Describe lost %q:\n%s", name, c.kept, out)
		}
	}
}

func TestDescribeKeepsExplicitFalse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "picard.yaml")
	if err := os.WriteFile(path, []byte("shared_host: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	d, err := ReadDeployment(path)
	if err != nil {
		t.Fatal(err)
	}

	if d.empty() {
		t.Fatal("an explicit shared_host: false is a stated fact, not an empty deployment")
	}

	if !strings.Contains(d.Describe(), "shared_host: false") {
		t.Errorf("explicit false was dropped:\n%s", d.Describe())
	}
}
