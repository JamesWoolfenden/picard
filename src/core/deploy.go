package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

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

	return &d, nil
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
