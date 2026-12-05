package admission

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mayowa-id/cloud-shield/internal/policy"
	"github.com/mayowa-id/cloud-shield/internal/shared"
)

type testDeployment struct {
	inputs      []shared.AssessmentInput
	resolutions int
	starts      int
	startKey    string
}

func (d *testDeployment) Resolve(context.Context) (shared.AssessmentInput, error) {
	input := d.inputs[d.resolutions]
	d.resolutions++
	return input, nil
}

func (d *testDeployment) Start(_ context.Context, _ shared.AssessmentInput, key string) error {
	d.starts++
	d.startKey = key
	return nil
}

func TestGate(t *testing.T) {
	data, err := os.ReadFile("../../testdata/assessment.json")
	if err != nil {
		t.Fatal(err)
	}
	var input shared.AssessmentInput
	if err := json.Unmarshal(data, &input); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		decision       shared.Decision
		editResult     func(*shared.Assessment)
		editDeployment func(*shared.AssessmentInput)
		status         int
		want           shared.AdmissionOutcome
	}{
		{name: "approved", decision: shared.Allow, want: shared.AdmissionStarted},
		{name: "rejected", decision: shared.Deny, want: shared.AdmissionBlocked},
		{name: "review", decision: shared.Review, want: shared.AdmissionHeld},
		{name: "wrong tenant", decision: shared.Allow, editResult: func(a *shared.Assessment) { a.Tenant = "tenant_other" }, want: shared.AdmissionFailed},
		{name: "wrong deployment", decision: shared.Allow, editResult: func(a *shared.Assessment) { a.Deployment = "dep_other" }, want: shared.AdmissionFailed},
		{name: "wrong configuration hash", decision: shared.Allow, editResult: func(a *shared.Assessment) { a.ConfigHash = "bad" }, want: shared.AdmissionFailed},
		{name: "unexpected policy", decision: shared.Allow, editResult: func(a *shared.Assessment) { a.PolicyVersion = "demo-v2" }, want: shared.AdmissionFailed},
		{name: "expired result", decision: shared.Allow, editResult: func(a *shared.Assessment) { a.ExpiresAt = a.EvaluatedAt.Add(-time.Second) }, want: shared.AdmissionFailed},
		{name: "unknown decision", decision: "UNRECOGNIZED", want: shared.AdmissionFailed},
		{name: "changed image", decision: shared.Allow, editDeployment: func(a *shared.AssessmentInput) { a.ImageDigest = "sha256:" + strings.Repeat("b", 64) }, want: shared.AdmissionFailed},
		{name: "unavailable API", status: http.StatusServiceUnavailable, want: shared.AdmissionFailed},
		{name: "redirect", status: http.StatusTemporaryRedirect, want: shared.AdmissionFailed},
		{name: "unauthorized", status: http.StatusUnauthorized, want: shared.AdmissionFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/assessments" || r.Method != http.MethodPost ||
					r.Header.Get("Authorization") != "Bearer fixture-token" || r.Header.Get("Idempotency-Key") != "attempt-1" {
					t.Error("incorrect assessment request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if tc.status != 0 {
					if tc.status == http.StatusTemporaryRedirect {
						w.Header().Set("Location", "/different-endpoint")
					}
					w.WriteHeader(tc.status)
					return
				}
				var received shared.AssessmentInput
				if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
					t.Error(err)
					return
				}
				hash, err := policy.Normalize(&received)
				if err != nil {
					t.Error(err)
					return
				}
				now := time.Now().UTC()
				result := shared.Assessment{ID: "assessment-1", Resource: received.Resource, ConfigHash: hash,
					PolicyVersion: "demo-v1", Decision: tc.decision, EvaluatedAt: now, ExpiresAt: now.Add(shared.AssessmentTTL)}
				if tc.editResult != nil {
					tc.editResult(&result)
				}
				w.WriteHeader(http.StatusCreated)
				if err := json.NewEncoder(w).Encode(result); err != nil {
					t.Error(err)
				}
			}))
			defer api.Close()
			gate, err := New(api.URL, "fixture-token", "demo-v1")
			if err != nil {
				t.Fatal(err)
			}
			next := input
			if tc.editDeployment != nil {
				tc.editDeployment(&next)
			}
			deployment := &testDeployment{inputs: []shared.AssessmentInput{input, next}}
			result, err := gate.Admit(t.Context(), deployment, "attempt-1")
			if result.Outcome != tc.want || (err != nil) != (tc.want == shared.AdmissionFailed) {
				t.Fatalf("admit returned %s, %v, want %s", result.Outcome, err, tc.want)
			}
			if tc.want == shared.AdmissionStarted {
				if deployment.starts != 1 || deployment.resolutions != 2 || deployment.startKey != "attempt-1" {
					t.Fatal("approved start did not use the rechecked snapshot and attempt key")
				}
			} else if deployment.starts != 0 {
				t.Fatal("unapproved deployment started")
			}
			if tc.editResult == nil && tc.editDeployment == nil && tc.status == 0 && tc.want != shared.AdmissionFailed {
				shadow := &testDeployment{inputs: []shared.AssessmentInput{input}}
				observation, err := gate.Observe(t.Context(), shadow, "attempt-1")
				if err != nil || observation.Outcome != shared.AdmissionObserved ||
					observation.Assessment.Decision != tc.decision || shadow.starts != 0 || shadow.resolutions != 1 {
					t.Fatalf("unexpected shadow observation: %+v, %v", observation, err)
				}
			}
		})
	}
}
