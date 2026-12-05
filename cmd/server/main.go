package main

import (
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/mayowa-id/cloud-shield/internal/demo"
	"github.com/mayowa-id/cloud-shield/internal/policy"
	"github.com/mayowa-id/cloud-shield/internal/shared"
	"github.com/mayowa-id/cloud-shield/policies"
	"github.com/mayowa-id/cloud-shield/testdata"
)

//go:embed site
var assets embed.FS

type evaluation struct {
	Scenario string                  `json:"scenario"`
	Workload shared.Workload         `json:"workload"`
	Result   shared.PolicyEvaluation `json:"result"`
}

func main() {
	handler, err := newHandler()
	if err != nil {
		log.Fatal(err)
	}
	address := "127.0.0.1:18085"
	if port := os.Getenv("PORT"); port != "" {
		address = ":" + port
	}
	server := &http.Server{
		Addr: address, Handler: handler,
		ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute,
	}
	log.Printf("Cloud Shield demo listening on %s", address)
	log.Fatal(server.ListenAndServe())
}

func newHandler() (http.Handler, error) {
	bundle, err := policies.Demo()
	if err != nil {
		return nil, err
	}
	site, err := fs.Sub(assets, "site")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/demo/{scenario}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("scenario")
		input, err := testdata.Assessment()
		if err != nil {
			http.Error(w, "Demo unavailable", http.StatusInternalServerError)
			return
		}
		if err := demo.ApplyScenario(&input, id); err != nil {
			http.NotFound(w, r)
			return
		}
		hash, err := policy.Normalize(&input)
		if err != nil {
			http.Error(w, "Demo unavailable", http.StatusInternalServerError)
			return
		}
		decision := bundle.Evaluate(input, hash)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(evaluation{
			Scenario: id,
			Workload: input.Workload,
			Result: shared.PolicyEvaluation{
				Decision: decision.Decision, Risk: decision.Risk, Version: decision.PolicyVersion,
				Checksum: bundle.Checksum, Findings: decision.Findings, Reason: decision.Reason,
			},
		})
	})
	files := http.FileServerFS(site)
	for _, path := range []string{"/{$}", "/app.js", "/styles.css"} {
		mux.Handle("GET "+path, files)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		mux.ServeHTTP(w, r)
	}), nil
}
