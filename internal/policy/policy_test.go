package policy

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/mayowa-id/cloud-shield/internal/shared"
)

func TestEvaluation(t *testing.T) {
	fixture, err := os.ReadFile("../../testdata/assessment.json")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile("../../policies/demo-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := Load(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		edit     func(*shared.Workload)
		decision shared.Decision
		rules    []shared.RuleID
	}{
		{"safe", func(*shared.Workload) {}, shared.Allow, nil},
		{"privileged", func(w *shared.Workload) { *w.Privileged = true }, shared.Deny, []shared.RuleID{"SEC-001"}},
		{"mount", func(w *shared.Workload) { w.HostMounts = []string{"/data"} }, shared.Deny, []shared.RuleID{"SEC-002"}},
		{"namespace", func(w *shared.Workload) { *w.HostNetwork = true }, shared.Deny, []shared.RuleID{"SEC-003"}},
		{"capability", func(w *shared.Workload) { w.Capabilities = []string{"NET_ADMIN"} }, shared.Deny, []shared.RuleID{"SEC-004"}},
		{"socket", func(w *shared.Workload) { w.HostMounts = []string{"/run/docker.sock"} }, shared.Deny, []shared.RuleID{"SEC-002", "SEC-005"}},
		{"vpn", func(w *shared.Workload) { w.Purpose = "vpn"; w.Ports[0].Number = 1194 }, shared.Review, []shared.RuleID{"POL-001", "POL-002"}},
		{"port only", func(w *shared.Workload) { w.Ports[0].Number = 1194 }, shared.Allow, nil},
		{"precedence", func(w *shared.Workload) { *w.Privileged = true; w.Purpose = "proxy" }, shared.Deny, []shared.RuleID{"SEC-001", "POL-001"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var input shared.AssessmentInput
			if err := json.Unmarshal(fixture, &input); err != nil {
				t.Fatal(err)
			}
			tc.edit(&input.Workload)
			hash, err := Normalize(&input)
			if err != nil {
				t.Fatal(err)
			}
			result := bundle.Evaluate(input, hash)
			var rules []shared.RuleID
			for _, finding := range result.Findings {
				rules = append(rules, finding.Rule)
			}
			if result.Decision != tc.decision || !slices.Equal(tc.rules, rules) || result.ConfigHash != hash {
				t.Fatalf("unexpected result: %+v", result)
			}
			input.Workload.Privileged = nil
			if _, err := Normalize(&input); !errors.Is(err, ErrIncomplete) {
				t.Fatalf("missing effective setting: %v", err)
			}
		})
	}
}

func BenchmarkEvaluate(b *testing.B) {
	fixture, err := os.ReadFile("../../testdata/assessment.json")
	if err != nil {
		b.Fatal(err)
	}
	config, err := os.ReadFile("../../policies/demo-v1.json")
	if err != nil {
		b.Fatal(err)
	}
	bundle, err := Load(config)
	if err != nil {
		b.Fatal(err)
	}
	var input shared.AssessmentInput
	if err := json.Unmarshal(fixture, &input); err != nil {
		b.Fatal(err)
	}
	hash, err := Normalize(&input)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		bundle.Evaluate(input, hash)
	}
}
