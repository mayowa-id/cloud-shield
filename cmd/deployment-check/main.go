package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mayowa-id/cloud-shield/internal/admission"
	"github.com/mayowa-id/cloud-shield/internal/shared"
)

type effectiveInput struct {
	input shared.AssessmentInput
}

func (r effectiveInput) Resolve(context.Context) (shared.AssessmentInput, error) {
	return r.input, nil
}

func main() {
	os.Exit(run())
}

func run() int {
	api := flag.String("api", "", "Trusted assessment API origin")
	version := flag.String("policy", "", "Expected active policy version")
	key := flag.String("key", "", "Stable deployment attempt key")
	enforce := flag.Bool("enforce", false, "Use distinct exit codes for REVIEW and DENY")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Supply effective deployment metadata as JSON on standard input")
		return 1
	}
	gate, err := admission.New(*api, os.Getenv("CLOUD_SHIELD_TOKEN"), *version)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	input, err := readInput(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := gate.Observe(ctx, effectiveInput{input: input}, *key)
	if encodeErr := json.NewEncoder(os.Stdout).Encode(result); encodeErr != nil {
		fmt.Fprintln(os.Stderr, encodeErr)
		return 1
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if *enforce {
		switch result.Assessment.Decision {
		case shared.Review:
			return 2
		case shared.Deny:
			return 3
		}
	}
	return 0
}

func readInput(reader io.Reader) (shared.AssessmentInput, error) {
	var input shared.AssessmentInput
	const maxInput = 64 << 10
	limited := &io.LimitedReader{R: reader, N: maxInput + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return input, fmt.Errorf("read effective deployment metadata: %w", err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); limited.N == 0 || !errors.Is(err, io.EOF) {
		return input, errors.New("expected one JSON input no larger than 64 KiB")
	}
	return input, nil
}
