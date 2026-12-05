package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mayowa-id/cloud-shield/internal/policy"
	"github.com/mayowa-id/cloud-shield/internal/shared"
	"github.com/mayowa-id/cloud-shield/internal/store"
)

func TestPostgresLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for PostgreSQL integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	root, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	schema := "test_" + newID()
	if _, err := root.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := root.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := store.Store{Pool: pool}
	for range 2 {
		if err := db.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, string(readFixture(t, "../../testdata/seed.sql"))); err != nil {
		t.Fatal(err)
	}
	bundle, err := policy.Load(readFixture(t, "../../policies/demo-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ActivatePolicy(ctx, bundle, "build-one"); err != nil {
		t.Fatal(err)
	}
	next, err := policy.Load([]byte(`{"version":"demo-v2","prohibited_capabilities":["NET_ADMIN","SYS_ADMIN","NET_RAW"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ActivatePolicy(ctx, next, "build-two"); err != nil {
		t.Fatal(err)
	}
	mismatch := next
	mismatch.Checksum = bundle.Checksum
	if err := db.ActivatePolicy(ctx, mismatch, "rejected-build"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("activation accepted a conflicting checksum: %v", err)
	}
	if err := db.ActivatePolicy(ctx, bundle, "rollback-build"); err != nil {
		t.Fatal(err)
	}
	actors := []shared.Principal{
		{ID: "assessor", Token: "assessor", Tenant: "tenant_demo", Source: "demo_assessor", Scopes: []shared.Scope{shared.Assess}},
		{ID: "sensor", Token: "sensor", Tenant: "tenant_demo", Source: "fixture_demo", Scopes: []shared.Scope{shared.Ingest}},
		{ID: "operator", Token: "operator", Tenant: "tenant_demo", Scopes: []shared.Scope{shared.Read, shared.Operate}},
		{ID: "admin", Token: "admin", Tenant: "tenant_demo", Scopes: []shared.Scope{shared.PolicyAdmin}},
		{ID: "policy-auditor", Token: "policy-auditor", Tenant: "tenant_demo", Scopes: []shared.Scope{shared.PolicyAudit}},
		{ID: "monitor", Token: "monitor", Tenant: "tenant_demo", Scopes: []shared.Scope{shared.Monitor}},
		{ID: "other", Token: "other", Tenant: "tenant_other", Scopes: []shared.Scope{shared.Read}},
	}
	api := API{Store: db, Policy: bundle, Principals: actors, AllowFixtures: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	handler := api.Handler()
	call := func(method, path, token, key string, body []byte) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	const activationsPath = "/v1/policies/activations"
	checkResponse(t, call("GET", activationsPath, "", "", nil), 401, (*shared.Alert)(nil))
	checkResponse(t, call("GET", activationsPath, "admin", "", nil), 403, (*shared.Alert)(nil))
	var activations []shared.PolicyActivation
	checkResponse(t, call("GET", activationsPath, "policy-auditor", "", nil), 200, &activations)
	if len(activations) != 3 || activations[0].Build != "rollback-build" ||
		activations[0].Version != bundle.Version || activations[0].Checksum != bundle.Checksum ||
		activations[1].Version != next.Version || activations[1].Checksum != next.Checksum ||
		activations[2].Build != "build-one" || activations[0].ActivatedAt.IsZero() {
		t.Fatalf("unexpected policy activation history: %+v", activations)
	}
	assessment := readFixture(t, "../../testdata/assessment.json")
	var saved shared.Assessment
	checkResponse(t, call("POST", "/v1/assessments", "assessor", "key-1", assessment), 201, &saved)
	checkResponse(t, call("POST", "/v1/assessments", "assessor", "key-1", assessment), 200, &saved)
	checkResponse(t, call("POST", "/v1/assessments", "assessor", "key-1", bytes.Replace(assessment, []byte("8080"), []byte("8081"), 1)), 409, (*shared.Alert)(nil))
	checkResponse(t, call("GET", "/v1/assessments/"+saved.ID, "other", "", nil), 404, (*shared.Alert)(nil))
	checkResponse(t, call("GET", "/v1/assessments/"+saved.ID, "operator", "", nil), 200, &saved)
	checkResponse(t, call("GET", "/v1/assessments", "assessor", "", nil), 403, (*shared.Alert)(nil))
	var history page[shared.Assessment]
	checkResponse(t, call("GET", "/v1/assessments", "other", "", nil), 200, &history)
	if len(history.Items) != 0 {
		t.Fatal("assessment leaked across tenants")
	}
	const createConcurrent = 8
	assessmentReplies := make(chan *httptest.ResponseRecorder, createConcurrent)
	var assessmentGroup sync.WaitGroup
	for range createConcurrent {
		assessmentGroup.Go(func() {
			assessmentReplies <- call("POST", "/v1/assessments", "assessor", "concurrent-key", assessment)
		})
	}
	assessmentGroup.Wait()
	close(assessmentReplies)
	var concurrentID string
	assessmentCreates := 0
	for response := range assessmentReplies {
		if response.Code == 201 {
			assessmentCreates++
		} else if response.Code != 200 {
			t.Fatalf("unexpected assessment response %d %s", response.Code, response.Body.String())
		}
		var result shared.Assessment
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if concurrentID != "" && result.ID != concurrentID {
			t.Fatal("identical concurrent requests returned different assessments")
		}
		concurrentID = result.ID
	}
	if assessmentCreates != 1 {
		t.Fatalf("created %d assessments from one key", assessmentCreates)
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE audit_log ADD CONSTRAINT simulate_audit_failure CHECK (action != 'assessment.created') NOT VALID"); err != nil {
		t.Fatal(err)
	}
	checkResponse(t, call("POST", "/v1/assessments", "assessor", "rollback-key", assessment), 503, (*shared.Alert)(nil))
	var leaked int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM assessments WHERE idempotency_key='rollback-key'").Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("failed audit left an assessment behind: count=%d err=%v", leaked, err)
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE audit_log DROP CONSTRAINT simulate_audit_failure"); err != nil {
		t.Fatal(err)
	}
	event := shared.RuntimeEvent{
		Resource: shared.Resource{Tenant: "tenant_demo", Service: "service_api", Deployment: "dep_demo"},
		ID:       "event-1", Source: "fixture_demo", OccurredAt: time.Now().UTC(), Type: shared.UnauthorizedNetworkAccess,
		Attributes: shared.EventAttributes{TargetClass: "protected-platform-service", Result: "denied"},
	}
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	replies := make(chan *httptest.ResponseRecorder, 12)
	for range 12 {
		group.Go(func() { replies <- call("POST", "/v1/runtime-events", "sensor", "", payload) })
	}
	group.Wait()
	close(replies)
	var receipt shared.EventReceipt
	created := 0
	for response := range replies {
		if response.Code == 201 {
			created++
		} else if response.Code != 200 {
			t.Fatalf("unexpected ingest response %d %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
	}
	if created != 1 {
		t.Fatalf("created %d events from one ID", created)
	}
	event.OccurredAt = event.OccurredAt.Add(time.Second)
	changed, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	checkResponse(t, call("POST", "/v1/runtime-events", "sensor", "", changed), 409, (*shared.Alert)(nil))
	path := "/v1/alerts/" + receipt.AlertID
	var alert shared.Alert
	checkResponse(t, call("GET", path, "operator", "", nil), 200, &alert)
	if alert.Count != 1 {
		t.Fatalf("replay multiplied alert: %+v", alert)
	}
	checkResponse(t, call("POST", "/v1/runtime-events", "sensor", "", []byte(strings.Replace(string(payload), "event-1", "event-2", 1))), 201, (*shared.Alert)(nil))
	checkResponse(t, call("GET", path, "operator", "", nil), 200, &alert)
	if alert.Count != 2 {
		t.Fatalf("events did not correlate: %+v", alert)
	}
	checkResponse(t, call("GET", path, "other", "", nil), 404, (*shared.Alert)(nil))
	checkResponse(t, call("POST", path+"/acknowledge", "operator", "", []byte(`{"version":2,"reason":"fixture reviewed"}`)), 200, &alert)
	checkResponse(t, call("POST", path+"/resolve", "operator", "", []byte(`{"version":2,"reason":"fixture reviewed"}`)), 409, (*shared.Alert)(nil))
	checkResponse(t, call("POST", path+"/resolve", "operator", "", []byte(`{"version":3,"reason":"fixture reviewed"}`)), 200, &alert)
	var audit []shared.AuditEntry
	checkResponse(t, call("GET", "/v1/audit", "operator", "", nil), 200, &audit)
	if alert.Status != shared.Resolved || len(audit) != 6 {
		t.Fatalf("unexpected alert or audit result: %+v (%d audit records)", alert, len(audit))
	}
	var simulation shared.SimulationResult
	checkResponse(t, call("POST", path+"/simulate", "operator", "", []byte(`{"action":"QUARANTINE","reason":"walkthrough"}`)), 200, &simulation)
	if simulation.Status != shared.Simulated {
		t.Fatalf("unexpected simulation response: %+v", simulation)
	}
	checkResponse(t, call("GET", path, "operator", "", nil), 200, &alert)
	if alert.Status != shared.Resolved {
		t.Fatal("response simulation changed alert state")
	}
	checkResponse(t, call("POST", "/v1/runtime-events", "sensor", "", []byte(strings.Replace(string(payload), "event-1", "event-3", 1))), 201, (*shared.Alert)(nil))
	var activeID string
	if err := pool.QueryRow(ctx, "SELECT alert_id FROM runtime_events WHERE event_id='event-3'").Scan(&activeID); err != nil || activeID == alert.ID {
		t.Fatalf("new event reused a resolved alert: id=%q err=%v", activeID, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE alerts SET first_seen=first_seen-interval '6 minutes' WHERE id=$1", activeID); err != nil {
		t.Fatal(err)
	}
	checkResponse(t, call("POST", "/v1/runtime-events", "sensor", "", []byte(strings.Replace(string(payload), "event-1", "event-4", 1))), 201, (*shared.Alert)(nil))
	var laterID string
	if err := pool.QueryRow(ctx, "SELECT alert_id FROM runtime_events WHERE event_id='event-4'").Scan(&laterID); err != nil || laterID == activeID {
		t.Fatalf("event outside window reused the old alert: id=%q err=%v", laterID, err)
	}
	input := bytes.Replace(assessment, []byte(`"capabilities_added": []`), []byte(`"capabilities_added": ["NET_RAW"]`), 1)
	comparisonPayload := []byte(`{"candidate":{"version":"2026-12-05.v2","prohibited_capabilities":["NET_ADMIN","SYS_ADMIN","NET_RAW"]},"input":` + string(input) + "}")
	checkResponse(t, call("POST", "/v1/policies/simulate", "operator", "", comparisonPayload), 403, (*shared.Alert)(nil))
	foreign := bytes.Replace(comparisonPayload, []byte("tenant_demo"), []byte("tenant_other"), 1)
	checkResponse(t, call("POST", "/v1/policies/simulate", "admin", "", foreign), 403, (*shared.Alert)(nil))
	var comparison shared.PolicyComparison
	checkResponse(t, call("POST", "/v1/policies/simulate", "admin", "", comparisonPayload), 200, &comparison)
	if comparison.Active.Decision != shared.Allow || comparison.Candidate.Decision != shared.Deny {
		t.Fatalf("unexpected policy comparison: %+v", comparison)
	}
	checkResponse(t, call("GET", "/v1/audit", "operator", "", nil), 200, &audit)
	if len(audit) == 0 || audit[0].Action != "policy.simulated" ||
		!strings.Contains(audit[0].Reason, comparison.Candidate.Checksum) {
		t.Fatalf("policy simulation audit entry missing: %+v", audit)
	}
	checkResponse(t, call("POST", "/v1/assessments", "assessor", "after-preview", input), 201, &saved)
	if saved.PolicyVersion != bundle.Version || saved.Decision != shared.Allow {
		t.Fatal("simulation changed the active policy")
	}
	checkResponse(t, call("GET", "/metrics", "operator", "", nil), 403, (*shared.Alert)(nil))
	metrics := call("GET", "/metrics", "monitor", "", nil)
	checkResponse(t, metrics, 200, (*shared.Alert)(nil))
	if !strings.Contains(metrics.Body.String(), `cloud_shield_runtime_ingest_total{outcome="duplicate"} 11`) ||
		strings.Contains(metrics.Body.String(), "tenant_demo") {
		t.Fatalf("unexpected metrics: %s", metrics.Body.String())
	}
}

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type testResponse interface {
	*shared.Assessment | *shared.Alert | *shared.SimulationResult | *shared.PolicyComparison | *page[shared.Assessment] | *[]shared.AuditEntry | *[]shared.PolicyActivation
}

// Keep optional response decoding typed, including status-only assertions.
func checkResponse[T testResponse](t *testing.T, response *httptest.ResponseRecorder, status int, dest T) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("status %d, want %d: %s", response.Code, status, response.Body.String())
	}
	if dest != nil {
		if err := json.Unmarshal(response.Body.Bytes(), dest); err != nil {
			t.Fatal(err)
		}
	}
}
