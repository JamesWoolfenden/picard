package core

import (
	"strings"
	"unicode"
)

// maxNameRunes bounds a project name taken from a lock, manifest or go.mod.
const maxNameRunes = 200

// scrub makes text safe to print on one terminal or CI log line: every control
// character (C0, DEL, C1 - newline, carriage return and ESC included) and the Unicode
// line and paragraph separators becomes a space. Lock files, PRs and advisories are
// written by other people, and GitHub Actions treats a stdout line that starts with
// "::" as a workflow command, so untrusted text must never be able to start a line.
func scrub(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return ' '
		}

		return r
	}, s)
}

// cleanName is scrub for a project name read from a file, trimmed and cut to
// maxNameRunes so it can neither hold a newline nor swamp the output.
func cleanName(s string) string {
	s = strings.TrimSpace(scrub(s))

	if r := []rune(s); len(r) > maxNameRunes {
		s = string(r[:maxNameRunes]) + "…"
	}

	return s
}

// cell is scrub for a value printed in a table or at the start of an output line. A
// value beginning "::" would make the line a GitHub Actions workflow command, so the
// leading colons are separated ("::error::x" prints as ": :error::x"), which keeps the
// text readable and stops the runner treating the line as a command.
func cell(s string) string {
	s = scrub(s)

	if strings.HasPrefix(strings.TrimLeft(s, " "), "::") {
		s = ": :" + strings.TrimPrefix(strings.TrimLeft(s, " "), "::")
	}

	return s
}
