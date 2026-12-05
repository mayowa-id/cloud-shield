package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/mayowa-id/cloud-shield/internal/admission"
	"github.com/mayowa-id/cloud-shield/internal/shared"
)

type fixtureDeployment struct {
	input   shared.AssessmentInput
	started bool
}

func (d *fixtureDeployment) Resolve(context.Context) (shared.AssessmentInput, error) {
	return d.input, nil
}

func (d *fixtureDeployment) Start(ctx context.Context, _ shared.AssessmentInput, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.started = true
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	api := flag.String("api", "http://127.0.0.1:8080", "Cloud Shield assessment API origin")
	version := flag.String("policy", "demo-v1", "Expected active policy version")
	credentials := flag.String("principals", "principals.json", "Path to local fixture credentials")
	inputPath := flag.String("input", "testdata/assessment.json", "Path to the assessment fixture")
	scenario := flag.String("scenario", "safe", "Fixture scenario: safe, privileged, vpn, or port-only")
	key := flag.String("key", "", "Optional idempotency key for retrying this attempt")
	shadow := flag.Bool("shadow", false, "Record the assessment without invoking startup")
	flag.Parse()

	var input shared.AssessmentInput
	data, err := os.ReadFile(*inputPath)
	if err != nil {
		return fmt.Errorf("read workload fixture: %w", err)
	}
	if err := json.Unmarshal(data, &input); err != nil {
		return fmt.Errorf("decode workload fixture: %w", err)
	}
	switch *scenario {
	case "safe":
	case "privileged":
		privileged := true
		input.Workload.Privileged = &privileged
	case "vpn":
		input.Workload.Purpose = shared.VPN
		input.Workload.Ports = append(input.Workload.Ports, shared.Port{Protocol: shared.UDP, Number: 1194})
	case "port-only":
		input.Workload.Ports = append(input.Workload.Ports, shared.Port{Protocol: shared.UDP, Number: 1194})
	default:
		return fmt.Errorf("unknown fixture scenario %q", *scenario)
	}
	token, err := readToken(*credentials, input)
	if err != nil {
		return err
	}
	gate, err := admission.New(*api, token, *version)
	if err != nil {
		return err
	}
	attempt := *key
	if attempt == "" {
		var random [16]byte
		rand.Read(random[:])
		attempt = hex.EncodeToString(random[:])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deployment := &fixtureDeployment{input: input}
	var result shared.AdmissionResult
	if *shadow {
		result, err = gate.Observe(ctx, deployment, attempt)
	} else {
		result, err = gate.Admit(ctx, deployment, attempt)
	}
	output := struct {
		shared.AdmissionResult
		Key            string `json:"idempotency_key"`
		FixtureStarted bool   `json:"fixture_started"`
	}{AdmissionResult: result, Key: attempt, FixtureStarted: deployment.started}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if encodeErr := encoder.Encode(output); encodeErr != nil {
		return encodeErr
	}
	return err
}

func readToken(path string, input shared.AssessmentInput) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read fixture credentials: %w", err)
	}
	var principals []shared.Principal
	if err := json.Unmarshal(data, &principals); err != nil {
		return "", errors.New("invalid fixture credentials file")
	}
	for _, principal := range principals {
		if principal.Tenant == input.Tenant && principal.Source == input.Source && slices.Contains(principal.Scopes, shared.Assess) {
			return principal.Token, nil
		}
	}
	return "", errors.New("no assessor credential matches the fixture tenant and source")
}
