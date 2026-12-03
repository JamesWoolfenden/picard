package core

import (
	"strings"
	"testing"
)

func TestNormalizePlatform(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{"linux", "linux", false},
		{"windows", "windows", false},
		{"macos", "macos", false},
		{"Linux", "linux", false},
		{"WINDOWS", "windows", false},
		{"  macOS ", "macos", false},
		{"win", "windows", false},
		{"win32", "windows", false},
		{"darwin", "macos", false},
		{"Mac", "macos", false},
		{"macosx", "macos", false},
		{"osx", "macos", false},
		{"", "", false},
		{"bogus", "", true},
		{"ubuntu", "", true},
		{"linux/amd64", "", true},
		{"   ", "", false},
	}

	for _, c := range cases {
		got, err := NormalizePlatform(c.in)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("NormalizePlatform(%q) = %q, %v; want %q, error %v", c.in, got, err, c.want, c.wantErr)
		}

		if err != nil {
			for _, accepted := range []string{"linux", "windows", "macos"} {
				if !strings.Contains(err.Error(), accepted) {
					t.Errorf("NormalizePlatform(%q) error %q does not list %q", c.in, err, accepted)
				}
			}
		}
	}
}

func TestNormalizeArch(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{"x86_64", "x86_64", false},
		{"arm64", "arm64", false},
		{"AMD64", "x86_64", false},
		{"x64", "x86_64", false},
		{"x86-64", "x86_64", false},
		{" aarch64 ", "arm64", false},
		{"ARM64", "arm64", false},
		{"", "x86_64", false},
		{"i386", "", true},
		{"riscv", "", true},
	}

	for _, c := range cases {
		got, err := NormalizeArch(c.in)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("NormalizeArch(%q) = %q, %v; want %q, error %v", c.in, got, err, c.want, c.wantErr)
		}

		if err != nil && (!strings.Contains(err.Error(), "x86_64") || !strings.Contains(err.Error(), "arm64")) {
			t.Errorf("NormalizeArch(%q) error %q does not list the accepted values", c.in, err)
		}
	}
}
