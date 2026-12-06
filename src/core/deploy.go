package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"strings"

	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"
)

// Deployment describes how the project actually runs - what an advisory's preconditions
// are checked against. Kept to facts an operator can state with confidence; anything
// left out is treated as unknown, never as safe.
type Deployment struct {
	// Platform is the OS the production install runs on: linux, windows or macos.
	Platform string `yaml:"platform,omitempty" json:"platform,omitempty"`
	// Container: runs in a container (its own filesystem and process namespace).
	// A nil pointer means the fact was left out (unknown), which differs from a stated false.
	Container *bool `yaml:"container,omitempty" json:"container,omitempty"`
	// SharedHost: other, untrusted local users or processes share the machine/container.
	SharedHost *bool `yaml:"shared_host,omitempty" json:"shared_host,omitempty"`
	// OutboundTLS: makes HTTPS/TLS connections to other services.
	OutboundTLS *bool `yaml:"outbound_tls,omitempty" json:"outbound_tls,omitempty"`
	// Exposed lists what's reachable from outside, e.g. "HTTP API on the tailnet".
	Exposed []string `yaml:"exposed,omitempty" json:"exposed,omitempty"`
	// UntrustedInput lists input an attacker could control, e.g. "uploaded media files".
	UntrustedInput []string `yaml:"untrusted_input,omitempty" json:"untrusted_input,omitempty"`
	// Notes is anything else worth knowing, in prose.
	Notes string `yaml:"notes,omitempty" json:"notes,omitempty"`
	// Decisions records decisions about dependencies the surface review flagged. It is not
	// a deployment fact, so it is left out of what assessments see.
	Decisions []Decision `yaml:"decisions,omitempty" json:"decisions,omitempty"`
}

// ReadDeployment reads a picard.yaml.
func ReadDeployment(path string) (*Deployment, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var d Deployment
	if err := yaml.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	for _, a := range d.Decisions {
		if err := a.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}

	warnUnknownKeys(path, data)

	return &d, nil
}

const (
	maxUnknownKeysLogged = 10
	maxKeyRunes          = 60
)

// warnUnknownKeys logs one warning per file naming every key the Deployment format does
// not know. A misspelt fact ("shared-host") is ignored and so treated as unknown, which a
// user who believes they stated it would never notice; the file still decodes leniently so
// existing files with extra keys keep working.
func warnUnknownKeys(path string, data []byte) {
	var root yaml.Node
	if yaml.Unmarshal(data, &root) != nil || len(root.Content) == 0 {
		return
	}

	var unknown []string

	collectUnknownKeys(root.Content[0], reflect.TypeOf(Deployment{}), "", &unknown)

	if len(unknown) == 0 {
		return
	}

	known := yamlKeys(reflect.TypeOf(Deployment{}))
	parts := make([]string, 0, maxUnknownKeysLogged+1)

	for i, k := range unknown {
		if i == maxUnknownKeysLogged {
			parts = append(parts, fmt.Sprintf("and %d more", len(unknown)-maxUnknownKeysLogged))

			break
		}

		parts = append(parts, describeUnknownKey(k, known))
	}

	log.Warn().Msgf("%s: unknown key(s) %s - ignored, so that fact is treated as unknown",
		cleanName(path), strings.Join(parts, "; "))
}

// describeUnknownKey quotes a key (scrubbed and capped) with a did-you-mean when a known
// top-level key is close.
func describeUnknownKey(k string, known []string) string {
	out := fmt.Sprintf("%q", capKey(k))

	if strings.Contains(k, ".") {
		return out // nested: the top-level keys are no guide
	}

	norm := strings.ReplaceAll(strings.ToLower(k), "-", "_")

	for _, cand := range known {
		if norm == cand || editDistance(norm, cand) <= 2 {
			return out + fmt.Sprintf(" (did you mean %q?)", cand)
		}
	}

	return out
}

func capKey(k string) string {
	k = scrub(k)
	if r := []rune(k); len(r) > maxKeyRunes {
		k = string(r[:maxKeyRunes]) + "…"
	}

	return k
}

// yamlKeys lists the yaml key names of a struct type.
func yamlKeys(t reflect.Type) []string {
	var keys []string

	for i := 0; i < t.NumField(); i++ {
		if name := strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]; name != "" && name != "-" {
			keys = append(keys, name)
		}
	}

	return keys
}

// collectUnknownKeys walks a yaml node alongside the Go type it decodes into, adding the
// path of every mapping key the type has no field for.
func collectUnknownKeys(n *yaml.Node, t reflect.Type, prefix string, out *[]string) {
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}

	switch {
	case t.Kind() == reflect.Slice && n.Kind == yaml.SequenceNode:
		for _, c := range n.Content {
			collectUnknownKeys(c, t.Elem(), prefix, out)
		}
	case t.Kind() == reflect.Struct && n.Kind == yaml.MappingNode:
		fields := map[string]reflect.Type{}

		for i := 0; i < t.NumField(); i++ {
			if name := strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0]; name != "" && name != "-" {
				fields[name] = t.Field(i).Type
			}
		}

		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i].Value

			ft, ok := fields[key]
			if !ok {
				*out = append(*out, prefix+key)

				continue
			}

			collectUnknownKeys(n.Content[i+1], ft, prefix+key+".", out)
		}
	}
}

// editDistance is the Levenshtein distance between two short strings.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)

	for j := range prev {
		prev[j] = j
	}

	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i

		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}

			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}

		prev = cur
	}

	return prev[len(rb)]
}

// Describe renders the deployment for an assessment prompt.
func (d *Deployment) Describe() string {
	if d == nil || d.empty() {
		return "Unknown - no deployment description given. Treat every precondition as possibly met."
	}

	facts := *d
	facts.Decisions = nil

	data, _ := yaml.Marshal(facts)

	return string(data)
}

// Hash identifies this deployment description, so cached assessments made against a
// different one aren't reused.
func (d *Deployment) Hash() string {
	sum := sha256.Sum256([]byte(d.Describe()))

	return hex.EncodeToString(sum[:8])
}

// empty: no deployment fact is stated (decisions alone don't count), so a picard.yaml that
// only records decisions means the same as none.
func (d *Deployment) empty() bool {
	return d.Platform == "" && d.Container == nil && d.SharedHost == nil && d.OutboundTLS == nil &&
		len(d.Exposed) == 0 && len(d.UntrustedInput) == 0 && d.Notes == ""
}
