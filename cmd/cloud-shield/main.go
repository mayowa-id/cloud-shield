package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mayowa-id/cloud-shield/internal/httpapi"
	"github.com/mayowa-id/cloud-shield/internal/policy"
	"github.com/mayowa-id/cloud-shield/internal/shared"
	"github.com/mayowa-id/cloud-shield/internal/store"
)

var build = "development"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("cloud shield stopped", "reason", err.Error())
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	mode := "serve"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if len(os.Args) > 2 || (mode != "serve" && mode != "migrate") {
		return errors.New("usage: cloud-shield [serve|migrate]")
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return errors.New("DATABASE_URL is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pool, err := pgxpool.New(startup, dsn)
	if err != nil {
		return errors.New("invalid database configuration")
	}
	defer pool.Close()
	db := store.Store{Pool: pool}
	if mode == "migrate" {
		if err := db.Migrate(startup); err != nil {
			return fmt.Errorf("database migration failed: %T", err)
		}
		return nil
	}
	policyFile := setting("POLICY_FILE", "policies/demo-v1.json")
	data, err := os.ReadFile(policyFile)
	if err != nil {
		return errors.New("could not read POLICY_FILE")
	}
	bundle, err := policy.Load(data)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	principals, err := loadPrincipals(os.Getenv("PRINCIPALS_FILE"), os.Getenv("PRINCIPALS_JSON"))
	if err != nil {
		return err
	}
	fixtures, err := strconv.ParseBool(setting("ALLOW_FIXTURES", "false"))
	if err != nil {
		return errors.New("ALLOW_FIXTURES must be a boolean")
	}
	host := setting("HOST", "127.0.0.1")
	if fixtures && host != "127.0.0.1" && host != "::1" {
		return errors.New("fixture ingestion requires a loopback listen address")
	}
	port := setting("PORT", "8080")
	numericPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil || numericPort == 0 {
		return errors.New("PORT must be between 1 and 65535")
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("bind HTTP listener: %w", err)
	}
	defer listener.Close()
	if err := db.ActivatePolicy(startup, bundle, build); err != nil {
		return errors.New("could not record policy activation, check migrations and bundle checksum")
	}
	api := httpapi.API{Store: db, Policy: bundle, Principals: principals, AllowFixtures: fixtures, Build: build, Logger: logger}
	server := &http.Server{
		Handler: api.Handler(), ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
	}
	result := make(chan error, 1)
	go func() { result <- server.Serve(listener) }()
	logger.Info("listening", "address", listener.Addr().String(), "policy_version", bundle.Version, "policy_checksum", bundle.Checksum)
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

func setting(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func loadPrincipals(path, inline string) ([]shared.Principal, error) {
	var data []byte
	switch {
	case path != "" && inline != "":
		return nil, errors.New("configure exactly one of PRINCIPALS_FILE or PRINCIPALS_JSON")
	case inline != "":
		data = []byte(inline)
	case path != "":
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, errors.New("PRINCIPALS_FILE must point to a readable credential file")
		}
	default:
		return nil, errors.New("PRINCIPALS_FILE or PRINCIPALS_JSON is required")
	}
	var principals []shared.Principal
	if err := json.Unmarshal(data, &principals); err != nil || len(principals) == 0 {
		return nil, errors.New("invalid principals JSON")
	}
	ids := make(map[string]bool)
	tokens := make(map[string]bool)
	for _, principal := range principals {
		if !policy.ValidID(principal.ID) || !policy.ValidID(principal.Tenant) || len(principal.Token) < 32 ||
			len(principal.Scopes) == 0 || ids[principal.ID] || tokens[principal.Token] {
			return nil, errors.New("invalid or duplicate principal")
		}
		if (slices.Contains(principal.Scopes, shared.Assess) || slices.Contains(principal.Scopes, shared.Ingest)) && !policy.ValidID(principal.Source) {
			return nil, errors.New("writer principal requires a valid source ID")
		}
		for _, scope := range principal.Scopes {
			switch scope {
			case shared.Assess, shared.Read, shared.Ingest, shared.Operate, shared.PolicyAdmin, shared.PolicyAudit, shared.Monitor:
			default:
				return nil, errors.New("invalid principal scope")
			}
		}
		ids[principal.ID], tokens[principal.Token] = true, true
	}
	return principals, nil
}
