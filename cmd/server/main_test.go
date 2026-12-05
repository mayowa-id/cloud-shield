package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/mayowa-id/cloud-shield/internal/shared"
)

func TestDemoScenarios(t *testing.T) {
	handler, err := newHandler()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		scenario string
		decision shared.Decision
		rules    []shared.RuleID
	}{
		{scenario: "safe", decision: shared.Allow},
		{scenario: "privileged", decision: shared.Deny, rules: []shared.RuleID{"SEC-001"}},
		{scenario: "vpn", decision: shared.Review, rules: []shared.RuleID{"POL-001", "POL-002"}},
		{scenario: "port-only", decision: shared.Allow},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/demo/"+tc.scenario, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("status %d: %s", response.Code, response.Body.String())
			}
			var got evaluation
			if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			var rules []shared.RuleID
			for _, finding := range got.Result.Findings {
				rules = append(rules, finding.Rule)
			}
			if got.Result.Decision != tc.decision || !slices.Equal(rules, tc.rules) {
				t.Fatalf("decision %s with rules %v; want %s with rules %v", got.Result.Decision, rules, tc.decision, tc.rules)
			}
		})
	}
}

func TestDemoRoutes(t *testing.T) {
	handler, err := newHandler()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/", http.StatusOK},
		{http.MethodGet, "/styles.css", http.StatusOK},
		{http.MethodGet, "/app.js", http.StatusOK},
		{http.MethodGet, "/api/demo/unknown", http.StatusNotFound},
		{http.MethodPost, "/api/demo/safe", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/assessments", http.StatusNotFound},
		{http.MethodGet, "/IMPLEMENTATION_PLAN.md", http.StatusNotFound},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
		if response.Code != tc.status {
			t.Errorf("%s %s returned %d, want %d", tc.method, tc.path, response.Code, tc.status)
		}
	}
}
