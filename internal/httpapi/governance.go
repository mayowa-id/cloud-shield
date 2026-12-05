package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/mayowa-id/cloud-shield/internal/policy"
	"github.com/mayowa-id/cloud-shield/internal/shared"
)

func (a API) policyActivations(w http.ResponseWriter, r *http.Request, _ shared.Principal) {
	history, err := a.Store.PolicyActivations(r.Context())
	if err != nil {
		a.handleError(w, err)
		return
	}
	write(w, http.StatusOK, history)
}

func (a API) simulatePolicy(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	var request shared.PolicySimulationRequest
	if !decode(w, r, &request) {
		return
	}
	if request.Input.Tenant != actor.Tenant {
		fail(w, 403, "forbidden", "Resource outside authorized scope")
		return
	}
	hash, err := policy.Normalize(&request.Input)
	if errors.Is(err, policy.ErrIncomplete) {
		fail(w, 422, "SEC-006", err.Error())
		return
	}
	if err != nil {
		fail(w, 400, "invalid_workload", err.Error())
		return
	}
	data, err := json.Marshal(request.Candidate)
	if err != nil {
		a.handleError(w, err)
		return
	}
	candidate, err := policy.Load(data)
	if err != nil || candidate.Version == a.Policy.Version {
		fail(w, 400, "invalid_candidate", "Provide valid policy settings and a distinct candidate version")
		return
	}
	result := shared.PolicyComparison{
		ConfigHash: hash,
		Active:     compareEvaluation(a.Policy, request.Input, hash),
		Candidate:  compareEvaluation(candidate, request.Input, hash),
	}
	reason := fmt.Sprintf("%s %s %s to %s %s %s; configuration %s",
		result.Active.Version, result.Active.Checksum, result.Active.Decision,
		result.Candidate.Version, result.Candidate.Checksum, result.Candidate.Decision, result.ConfigHash)
	if err := a.Store.RecordPolicySimulation(r.Context(), actor, request.Input.Resource, reason); err != nil {
		a.handleError(w, err)
		return
	}
	write(w, 200, result)
}

func compareEvaluation(bundle policy.Bundle, input shared.AssessmentInput, hash string) shared.PolicyEvaluation {
	result := bundle.Evaluate(input, hash)
	return shared.PolicyEvaluation{Decision: result.Decision, Risk: result.Risk, Version: result.PolicyVersion,
		Checksum: bundle.Checksum, Findings: result.Findings, Reason: result.Reason}
}

type metrics struct {
	requests         [6]atomic.Uint64
	evaluations      atomic.Uint64
	evaluationNanos  atomic.Uint64
	ingestErrors     atomic.Uint64
	ingestDuplicates atomic.Uint64
	ingestAccepted   atomic.Uint64
}

func (m *metrics) observeRequest(status int) {
	if class := status / 100; class >= 1 && class < len(m.requests) {
		m.requests[class].Add(1)
	}
}

func (m *metrics) observeEvaluation(elapsed time.Duration) {
	m.evaluationNanos.Add(uint64(elapsed.Nanoseconds()))
	m.evaluations.Add(1)
}

func (a API) serveMetrics(w http.ResponseWriter, _ *http.Request, _ shared.Principal) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintln(w, "# TYPE cloud_shield_http_requests_total counter")
	for class := 1; class < len(a.metrics.requests); class++ {
		fmt.Fprintf(w, "cloud_shield_http_requests_total{status_class=%q} %d\n",
			fmt.Sprintf("%dxx", class), a.metrics.requests[class].Load())
	}
	fmt.Fprintln(w, "# TYPE cloud_shield_policy_evaluation_seconds summary")
	fmt.Fprintf(w, "cloud_shield_policy_evaluation_seconds_sum %.9f\n", float64(a.metrics.evaluationNanos.Load())/float64(time.Second))
	fmt.Fprintf(w, "cloud_shield_policy_evaluation_seconds_count %d\n", a.metrics.evaluations.Load())
	fmt.Fprintln(w, "# TYPE cloud_shield_runtime_ingest_total counter")
	fmt.Fprintf(w, "cloud_shield_runtime_ingest_total{outcome=\"accepted\"} %d\n", a.metrics.ingestAccepted.Load())
	fmt.Fprintf(w, "cloud_shield_runtime_ingest_total{outcome=\"duplicate\"} %d\n", a.metrics.ingestDuplicates.Load())
	fmt.Fprintf(w, "cloud_shield_runtime_ingest_total{outcome=\"error\"} %d\n", a.metrics.ingestErrors.Load())
}
