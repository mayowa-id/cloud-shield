package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mayowa-id/cloud-shield/internal/policy"
	"github.com/mayowa-id/cloud-shield/internal/shared"
	"github.com/mayowa-id/cloud-shield/internal/store"
)

type API struct {
	Store         store.Store
	Policy        policy.Bundle
	Principals    []shared.Principal
	AllowFixtures bool
	Build         string
	Logger        *slog.Logger
	quota         *requestQuota
	metrics       *metrics
}

type requestWindow struct {
	minute int64
	count  int
}

type requestQuota struct {
	mu      sync.Mutex
	windows map[string]requestWindow
}

func (q *requestQuota) take(id string, now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	minute := now.Unix() / 60
	window := q.windows[id]
	if window.minute != minute {
		window = requestWindow{minute: minute}
	}
	if window.count >= 120 {
		return false
	}
	window.count++
	q.windows[id] = window
	return true
}

type securedHandler func(http.ResponseWriter, *http.Request, shared.Principal)

type responseError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

type healthResponse struct {
	Status string `json:"status"`
}

type versionResponse struct {
	Build    string `json:"build"`
	Policy   string `json:"policy_version"`
	Checksum string `json:"policy_checksum"`
}

type page[T shared.Assessment | shared.Alert] struct {
	Items []T    `json:"items"`
	Next  string `json:"next_cursor,omitempty"`
}

type pageCursor struct {
	shared.Cursor
	Tenant  shared.TenantID  `json:"tenant_id"`
	Service shared.ServiceID `json:"service_id"`
	Path    string           `json:"path"`
}

func (a API) Handler() http.Handler {
	a.quota = &requestQuota{windows: make(map[string]requestWindow, len(a.Principals))}
	a.metrics = &metrics{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		write(w, http.StatusOK, healthResponse{"ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := a.Store.Pool.Ping(r.Context()); err != nil {
			a.handleError(w, err)
			return
		}
		write(w, http.StatusOK, healthResponse{"ready"})
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		write(w, http.StatusOK, versionResponse{Build: a.Build, Policy: a.Policy.Version, Checksum: a.Policy.Checksum})
	})
	mux.HandleFunc("POST /v1/assessments", a.require(shared.Assess, a.assess))
	mux.HandleFunc("GET /v1/assessments/{id}", a.require(shared.Read, a.assessment))
	mux.HandleFunc("GET /v1/assessments", a.require(shared.Read, a.assessments))
	mux.HandleFunc("POST /v1/runtime-events", a.require(shared.Ingest, a.ingest))
	mux.HandleFunc("GET /v1/alerts/{id}", a.require(shared.Read, a.alert))
	mux.HandleFunc("GET /v1/alerts", a.require(shared.Read, a.alerts))
	mux.HandleFunc("POST /v1/alerts/{id}/acknowledge", a.require(shared.Operate, a.changeAlert(shared.Acknowledged)))
	mux.HandleFunc("POST /v1/alerts/{id}/resolve", a.require(shared.Operate, a.changeAlert(shared.Resolved)))
	mux.HandleFunc("POST /v1/alerts/{id}/simulate", a.require(shared.Operate, a.simulate))
	mux.HandleFunc("GET /v1/audit", a.require(shared.Operate, a.audit))
	mux.HandleFunc("POST /v1/policies/simulate", a.require(shared.PolicyAdmin, a.simulatePolicy))
	mux.HandleFunc("GET /v1/policies/activations", a.require(shared.PolicyAudit, a.policyActivations))
	mux.HandleFunc("GET /metrics", a.require(shared.Monitor, a.serveMetrics))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := newID()
		w.Header().Set("X-Request-ID", requestID)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		response := &statusWriter{ResponseWriter: w, status: 200}
		start := time.Now()
		mux.ServeHTTP(response, r.WithContext(ctx))
		a.metrics.observeRequest(response.status)
		a.Logger.Info("request", "id", requestID, "method", r.Method, "status", response.status, "duration", time.Since(start))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func newID() string {
	var data [16]byte
	rand.Read(data[:])
	return hex.EncodeToString(data[:])
}

func (a API) require(scope shared.Scope, handler securedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if ok && token != "" {
			presented := sha256.Sum256([]byte(token))
			for _, principal := range a.Principals {
				configured := sha256.Sum256([]byte(principal.Token))
				if subtle.ConstantTimeCompare(presented[:], configured[:]) != 1 {
					continue
				}
				if !slices.Contains(principal.Scopes, scope) {
					fail(w, 403, "forbidden", "Permission denied")
					return
				}
				now := time.Now()
				if !a.quota.take(principal.ID, now) {
					w.Header().Set("Retry-After", strconv.FormatInt(60-now.Unix()%60, 10))
					fail(w, 429, "rate_limited", "Principal request limit reached")
					return
				}
				handler(w, r, principal)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, 401, "unauthenticated", "Valid bearer credentials required")
	}
}

func decode[T shared.AssessmentInput | shared.RuntimeEvent | shared.SimulationRequest | shared.PolicySimulationRequest | transition](w http.ResponseWriter, r *http.Request, dest *T) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		fail(w, 415, "unsupported_media_type", "Use application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	reader := json.NewDecoder(r.Body)
	reader.DisallowUnknownFields()
	err = reader.Decode(dest)
	if err == nil {
		var trailing json.RawMessage
		err = reader.Decode(&trailing)
		if errors.Is(err, io.EOF) {
			return true
		}
	}
	var oversized *http.MaxBytesError
	if errors.As(err, &oversized) {
		fail(w, 413, "body_too_large", "Request body exceeds 64 KiB")
		return false
	}
	fail(w, 400, "invalid_json", "Invalid JSON request body")
	return false
}

func (a API) assess(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	var input shared.AssessmentInput
	if !decode(w, r, &input) {
		return
	}
	if input.Tenant != actor.Tenant || input.Source != actor.Source {
		a.handleError(w, store.ErrScope)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !policy.ValidID(key) {
		fail(w, 400, "invalid_idempotency_key", "An Idempotency-Key of up to 64 identifier characters is required")
		return
	}
	hash, err := policy.Normalize(&input)
	if errors.Is(err, policy.ErrIncomplete) {
		fail(w, 422, "SEC-006", err.Error())
		return
	}
	if err != nil {
		fail(w, 400, "invalid_workload", err.Error())
		return
	}
	start := time.Now()
	result := a.Policy.Evaluate(input, hash)
	a.metrics.observeEvaluation(time.Since(start))
	result.ID = newID()
	result.EvaluatedAt = time.Now().UTC().Truncate(time.Microsecond)
	result.ExpiresAt = result.EvaluatedAt.Add(shared.AssessmentTTL)
	result, replay, err := a.Store.SaveAssessment(r.Context(), actor, key, input, result)
	if err != nil {
		a.handleError(w, err)
		return
	}
	status := http.StatusCreated
	if replay {
		status = http.StatusOK
	}
	write(w, status, result)
}

func (a API) ingest(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	defer func() {
		if response, ok := w.(*statusWriter); ok && response.status >= 400 {
			a.metrics.ingestErrors.Add(1)
		}
	}()
	if !a.AllowFixtures {
		fail(w, 404, "not_found", "Route unavailable")
		return
	}
	var event shared.RuntimeEvent
	if !decode(w, r, &event) {
		return
	}
	if event.Source != actor.Source || event.Tenant != actor.Tenant {
		a.handleError(w, store.ErrScope)
		return
	}
	if !policy.ValidID(event.ID) || !policy.ValidID(event.Service) || !policy.ValidID(event.Deployment) ||
		event.OccurredAt.IsZero() || event.Type != shared.UnauthorizedNetworkAccess ||
		event.Attributes.TargetClass != shared.ProtectedPlatformService || event.Attributes.Result != shared.Denied {
		fail(w, 400, "invalid_event", "Invalid event identity, time, type or attributes")
		return
	}
	event.OccurredAt = event.OccurredAt.UTC()
	data, err := json.Marshal(event)
	if err != nil {
		a.handleError(w, err)
		return
	}
	fingerprint := policy.Hash([]byte(strings.Join([]string{string(event.Tenant), string(event.Service), "RUN-001", string(event.Attributes.TargetClass)}, ":")))
	receipt, err := a.Store.SaveEvent(r.Context(), actor, event, policy.Hash(data), fingerprint, newID(), 5*time.Minute, 15*time.Minute)
	if err != nil {
		a.handleError(w, err)
		return
	}
	status := http.StatusCreated
	if receipt.Duplicate {
		status = http.StatusOK
		a.metrics.ingestDuplicates.Add(1)
	} else {
		a.metrics.ingestAccepted.Add(1)
	}
	write(w, status, receipt)
}

func (a API) assessment(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	result, err := a.Store.Assessment(r.Context(), actor.Tenant, r.PathValue("id"))
	if err != nil {
		a.handleError(w, err)
		return
	}
	write(w, 200, result)
}

func (a API) alert(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	result, err := a.Store.Alert(r.Context(), actor.Tenant, r.PathValue("id"))
	if err != nil {
		a.handleError(w, err)
		return
	}
	write(w, 200, result)
}

func (a API) audit(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	result, err := a.Store.Audit(r.Context(), actor.Tenant)
	if err != nil {
		a.handleError(w, err)
		return
	}
	write(w, 200, result)
}

type transition struct {
	Version int64  `json:"version"`
	Reason  string `json:"reason"`
}

func (a API) simulate(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	if !a.AllowFixtures {
		fail(w, 404, "not_found", "Route unavailable")
		return
	}
	var request shared.SimulationRequest
	if !decode(w, r, &request) {
		return
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if request.Action != shared.Quarantine || !validReason(request.Reason) {
		fail(w, 400, "invalid_simulation", "A supported action and a reason of up to 256 bytes are required")
		return
	}
	id := r.PathValue("id")
	if err := a.Store.RecordSimulation(r.Context(), actor, id, request); err != nil {
		a.handleError(w, err)
		return
	}
	write(w, 200, shared.SimulationResult{AlertID: id, Action: request.Action, Status: shared.Simulated})
}

func validReason(value string) bool {
	return len(value) > 0 && len(value) <= 256 && !strings.ContainsAny(value, "\x00\r\n")
}

func (a API) changeAlert(status shared.AlertStatus) securedHandler {
	return func(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
		var request transition
		if !decode(w, r, &request) {
			return
		}
		request.Reason = strings.TrimSpace(request.Reason)
		if request.Version <= 0 || !validReason(request.Reason) {
			fail(w, 400, "invalid_transition", "A positive version and a reason of up to 256 bytes are required")
			return
		}
		result, err := a.Store.ChangeAlert(r.Context(), actor, r.PathValue("id"), request.Version, status, request.Reason)
		if err != nil {
			a.handleError(w, err)
			return
		}
		write(w, 200, result)
	}
}

const pageSize = 25

func cursorFor(r *http.Request, tenant shared.TenantID) (pageCursor, bool) {
	query := r.URL.Query()
	service := shared.ServiceID(query.Get("service_id"))
	position := pageCursor{Tenant: tenant, Service: service, Path: r.URL.Path}
	if service != "" && !policy.ValidID(service) {
		return position, false
	}
	token := query.Get("cursor")
	if token == "" {
		return position, true
	}
	if len(token) > 1024 {
		return position, false
	}
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return position, false
	}
	var parsed pageCursor
	err = json.Unmarshal(data, &parsed)
	position.Cursor = parsed.Cursor
	return position, err == nil && parsed.Tenant == tenant && parsed.Service == service &&
		parsed.Path == r.URL.Path && policy.ValidID(parsed.ID) && !parsed.Time.IsZero()
}

func nextCursor(position pageCursor, id string, stamp time.Time) string {
	position.Cursor = shared.Cursor{Time: stamp, ID: id}
	data, _ := json.Marshal(position)
	return base64.RawURLEncoding.EncodeToString(data)
}

func (a API) assessments(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	position, ok := cursorFor(r, actor.Tenant)
	if !ok {
		fail(w, 400, "invalid_pagination", "Invalid service or cursor")
		return
	}
	results, err := a.Store.Assessments(r.Context(), actor.Tenant, position.Service, position.Cursor, pageSize+1)
	if err != nil {
		a.handleError(w, err)
		return
	}
	response := page[shared.Assessment]{Items: results}
	if len(results) > pageSize {
		last := results[pageSize-1]
		response.Items, response.Next = results[:pageSize], nextCursor(position, last.ID, last.EvaluatedAt)
	}
	write(w, 200, response)
}

func (a API) alerts(w http.ResponseWriter, r *http.Request, actor shared.Principal) {
	position, ok := cursorFor(r, actor.Tenant)
	if !ok {
		fail(w, 400, "invalid_pagination", "Invalid service or cursor")
		return
	}
	results, err := a.Store.Alerts(r.Context(), actor.Tenant, position.Service, position.Cursor, pageSize+1)
	if err != nil {
		a.handleError(w, err)
		return
	}
	response := page[shared.Alert]{Items: results}
	if len(results) > pageSize {
		last := results[pageSize-1]
		response.Items, response.Next = results[:pageSize], nextCursor(position, last.ID, last.FirstSeen)
	}
	write(w, 200, response)
}

func fail(w http.ResponseWriter, status int, code, detail string) {
	write(w, status, responseError{code, detail, w.Header().Get("X-Request-ID")})
}

func write[T healthResponse | versionResponse | responseError | shared.Assessment | shared.Alert | shared.EventReceipt | shared.SimulationResult | shared.PolicyComparison | []shared.PolicyActivation | []shared.AuditEntry | page[shared.Assessment] | page[shared.Alert]](w http.ResponseWriter, status int, body T) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (a API) handleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrScope):
		fail(w, 403, "forbidden", "Resource outside authorized scope")
	case errors.Is(err, store.ErrMissing):
		fail(w, 404, "not_found", "Resource not found")
	case errors.Is(err, store.ErrConflict):
		fail(w, 409, "conflict", "Request conflicts with existing state")
	case errors.Is(err, store.ErrEventTime):
		fail(w, 422, "event_time", "Event time outside acceptance window")
	default:
		a.Logger.Error("dependency failure", "request_id", w.Header().Get("X-Request-ID"))
		fail(w, 503, "unavailable", "Service temporarily unavailable")
	}
}
