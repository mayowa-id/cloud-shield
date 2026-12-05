package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mayowa-id/cloud-shield/internal/policy"
	"github.com/mayowa-id/cloud-shield/internal/shared"
)

// Resolver returns the effective configuration from the deployment system.
type Resolver interface {
	Resolve(context.Context) (shared.AssessmentInput, error)
}

// Deployment resolves authoritative metadata and starts the exact snapshot handed
// to it. Start must pin the digest and effective settings at the platform's final
// start boundary and handle repeated calls with the same attempt key idempotently.
type Deployment interface {
	Resolver
	Start(context.Context, shared.AssessmentInput, string) error
}

type Gate struct {
	endpoint       string
	token          string
	expectedPolicy string
	client         *http.Client
}

func New(baseURL, token, expectedPolicy string) (*Gate, error) {
	base, err := url.Parse(baseURL)
	if err != nil || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery ||
		base.Fragment != "" || (base.Path != "" && base.Path != "/") {
		return nil, errors.New("assessment API URL must be an origin")
	}
	ip := net.ParseIP(base.Hostname())
	if base.Scheme != "https" && (base.Scheme != "http" || ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("assessment API requires HTTPS or a loopback HTTP address")
	}
	if strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n") || strings.TrimSpace(expectedPolicy) == "" {
		return nil, errors.New("assessment credential and expected policy version are required")
	}
	base.Path = "/v1/assessments"
	return &Gate{endpoint: base.String(), token: token, expectedPolicy: expectedPolicy, client: &http.Client{
		Timeout:       6 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (g *Gate) Admit(ctx context.Context, deployment Deployment, key string) (shared.AdmissionResult, error) {
	result := shared.AdmissionResult{Outcome: shared.AdmissionFailed}
	assessment, err := g.evaluate(ctx, deployment, key)
	if err != nil {
		return result, err
	}
	result.Assessment = &assessment
	switch assessment.Decision {
	case shared.Review:
		result.Outcome = shared.AdmissionHeld
	case shared.Deny:
		result.Outcome = shared.AdmissionBlocked
	case shared.Allow:
		current, currentHash, err := resolve(ctx, deployment)
		if err != nil {
			return result, err
		}
		if currentHash != assessment.ConfigHash {
			return result, errors.New("effective deployment settings changed after assessment")
		}
		if err := checkFreshness(assessment, time.Now()); err != nil {
			return result, err
		}
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if err := deployment.Start(ctx, current, key); err != nil {
			return result, fmt.Errorf("start approved deployment: %w", err)
		}
		result.Outcome = shared.AdmissionStarted
	}
	return result, nil
}

// Observe evaluates through the same API and records its assessment without
// invoking the deployment system's start operation.
func (g *Gate) Observe(ctx context.Context, resolver Resolver, key string) (shared.AdmissionResult, error) {
	assessment, err := g.evaluate(ctx, resolver, key)
	if err != nil {
		return shared.AdmissionResult{Outcome: shared.AdmissionFailed}, err
	}
	return shared.AdmissionResult{Outcome: shared.AdmissionObserved, Assessment: &assessment}, nil
}

func (g *Gate) evaluate(ctx context.Context, resolver Resolver, key string) (shared.Assessment, error) {
	if !policy.ValidID(key) {
		return shared.Assessment{}, errors.New("invalid deployment attempt key")
	}
	input, hash, err := resolve(ctx, resolver)
	if err != nil {
		return shared.Assessment{}, err
	}
	assessment, err := g.assess(ctx, input, key)
	if err != nil {
		return shared.Assessment{}, err
	}
	if assessment.Resource != input.Resource || assessment.ConfigHash != hash ||
		assessment.PolicyVersion != g.expectedPolicy || !policy.ValidID(assessment.ID) {
		return shared.Assessment{}, errors.New("assessment does not match deployment or expected policy")
	}
	if err := checkFreshness(assessment, time.Now()); err != nil {
		return shared.Assessment{}, err
	}
	switch assessment.Decision {
	case shared.Allow, shared.Review, shared.Deny:
		return assessment, nil
	default:
		return shared.Assessment{}, errors.New("unrecognized assessment decision")
	}
}

func resolve(ctx context.Context, resolver Resolver) (shared.AssessmentInput, string, error) {
	input, err := resolver.Resolve(ctx)
	if err != nil {
		return input, "", fmt.Errorf("resolve effective deployment settings: %w", err)
	}
	// Keep the gate's normalized snapshot independent of the orchestrator's state.
	w := &input.Workload
	w.Privileged, w.HostNetwork = copyFlag(w.Privileged), copyFlag(w.HostNetwork)
	w.HostPID, w.HostIPC = copyFlag(w.HostPID), copyFlag(w.HostIPC)
	w.Capabilities, w.HostMounts = slices.Clone(w.Capabilities), slices.Clone(w.HostMounts)
	w.Ports, w.ServiceIndicators = slices.Clone(w.Ports), slices.Clone(w.ServiceIndicators)
	hash, err := policy.Normalize(&input)
	if err != nil {
		return input, "", fmt.Errorf("validate effective deployment settings: %w", err)
	}
	return input, hash, nil
}

func copyFlag(value *bool) *bool {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func checkFreshness(assessment shared.Assessment, now time.Time) error {
	if assessment.EvaluatedAt.IsZero() || assessment.EvaluatedAt.After(now.Add(30*time.Second)) ||
		!assessment.ExpiresAt.After(now) || !assessment.ExpiresAt.After(assessment.EvaluatedAt) ||
		assessment.ExpiresAt.Sub(assessment.EvaluatedAt) > shared.AssessmentTTL {
		return errors.New("assessment has expired or has invalid timestamps")
	}
	return nil
}

func (g *Gate) assess(ctx context.Context, input shared.AssessmentInput, key string) (shared.Assessment, error) {
	var assessment shared.Assessment
	payload, err := json.Marshal(input)
	if err != nil {
		return assessment, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint, bytes.NewReader(payload))
	if err != nil {
		return assessment, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Idempotency-Key", key)
	resp, err := g.client.Do(req)
	if err != nil {
		return assessment, fmt.Errorf("assessment API unavailable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return assessment, fmt.Errorf("assessment API returned HTTP %d", resp.StatusCode)
	}
	const maxResponse = 256 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return assessment, fmt.Errorf("read assessment response: %w", err)
	}
	if len(body) > maxResponse || json.Unmarshal(body, &assessment) != nil {
		return assessment, errors.New("invalid assessment response")
	}
	return assessment, nil
}
