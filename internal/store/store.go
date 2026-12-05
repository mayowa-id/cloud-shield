package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mayowa-id/cloud-shield/internal/policy"
	"github.com/mayowa-id/cloud-shield/internal/shared"
)

//go:embed schema.sql
var schema string

var (
	ErrMissing  = errors.New("record not found")
	ErrConflict = errors.New("request conflicts with existing state")
	ErrScope    = errors.New("resource outside registered scope")
)

type Store struct {
	Pool *pgxpool.Pool
}

func (s Store) Migrate(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lock(ctx, tx, "cloud-shield:migrate"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
}

func (s Store) ActivatePolicy(ctx context.Context, bundle policy.Bundle, build string) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO policy_bundles (version,checksum) VALUES ($1,$2) ON CONFLICT DO NOTHING`, bundle.Version, bundle.Checksum)
		if err != nil {
			return err
		}
		var checksum string
		if err := tx.QueryRow(ctx, `SELECT checksum FROM policy_bundles WHERE version=$1`, bundle.Version).Scan(&checksum); err != nil {
			return err
		}
		if checksum != bundle.Checksum {
			return ErrConflict
		}
		_, err = tx.Exec(ctx, `INSERT INTO policy_activations (policy_version,build) VALUES ($1,$2)`, bundle.Version, build)
		return err
	})
}

func (s Store) PolicyActivations(ctx context.Context) ([]shared.PolicyActivation, error) {
	rows, err := s.Pool.Query(ctx, `SELECT a.id,b.version,b.checksum,a.build,a.activated_at
		FROM policy_activations a JOIN policy_bundles b ON b.version=a.policy_version
		ORDER BY a.id DESC LIMIT 50`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	history := []shared.PolicyActivation{}
	for rows.Next() {
		var activation shared.PolicyActivation
		if err := rows.Scan(&activation.ID, &activation.Version, &activation.Checksum, &activation.Build, &activation.ActivatedAt); err != nil {
			return nil, err
		}
		history = append(history, activation)
	}
	return history, rows.Err()
}

func lock(ctx context.Context, tx pgx.Tx, key string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key)
	return err
}

func audit(ctx context.Context, tx pgx.Tx, actor shared.Principal, action, id, reason string) error {
	_, err := tx.Exec(ctx, `INSERT INTO audit_log (tenant_id,actor_id,action,resource_id,reason) VALUES ($1,$2,$3,$4,$5)`,
		actor.Tenant, actor.ID, action, id, reason)
	return err
}

func (s Store) SaveAssessment(ctx context.Context, actor shared.Principal, key string, input shared.AssessmentInput, result shared.Assessment) (shared.Assessment, bool, error) {
	input.Workload.HostMounts = redactedMounts(input.Workload.HostMounts)
	replayed := false
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lock(ctx, tx, "assessment:"+string(actor.Tenant)+":"+actor.ID+":"+key); err != nil {
			return err
		}
		var savedHash string
		var body []byte
		err := tx.QueryRow(ctx, `SELECT request_hash,result FROM assessments WHERE tenant_id=$1 AND actor_id=$2 AND idempotency_key=$3`,
			actor.Tenant, actor.ID, key).Scan(&savedHash, &body)
		switch {
		case err == nil:
			if savedHash != result.ConfigHash {
				return ErrConflict
			}
			replayed = true
			return json.Unmarshal(body, &result)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO assessments
			(id,tenant_id,service_id,deployment_id,actor_id,idempotency_key,request_hash,image_digest,policy_version,evaluated_at,result,input_snapshot)
			SELECT $1, tenant_id, service_id, deployment_id, $5,$6,$7,$8,$9,$10,$11,$12
			FROM deployments WHERE tenant_id=$2 AND service_id=$3 AND deployment_id=$4`,
			result.ID, result.Tenant, result.Service, result.Deployment, actor.ID, key, result.ConfigHash, input.ImageDigest,
			result.PolicyVersion, result.EvaluatedAt, result, input)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrScope
		}
		return audit(ctx, tx, actor, "assessment.created", result.ID, string(result.Decision))
	})
	return result, replayed, err
}

func redactedMounts(mounts []string) []string {
	redacted := make([]string, len(mounts))
	for index := range redacted {
		redacted[index] = "[redacted host path]"
	}
	return redacted
}

func (s Store) SaveEvent(ctx context.Context, actor shared.Principal, event shared.RuntimeEvent, hash, fingerprint, alertID string, window, maxAge time.Duration) (shared.EventReceipt, error) {
	receipt := shared.EventReceipt{ID: event.ID}
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var registered shared.Resource
		err := tx.QueryRow(ctx, `SELECT tenant_id,service_id,deployment_id FROM event_sources WHERE source_id=$1`, actor.Source).
			Scan(&registered.Tenant, &registered.Service, &registered.Deployment)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && registered != event.Resource {
			return ErrScope
		}
		if err != nil {
			return err
		}
		if err := lock(ctx, tx, "event:"+actor.Source+":"+event.ID); err != nil {
			return err
		}
		var savedHash string
		err = tx.QueryRow(ctx, `SELECT request_hash,alert_id FROM runtime_events WHERE source_id=$1 AND event_id=$2`, actor.Source, event.ID).
			Scan(&savedHash, &receipt.AlertID)
		if err == nil {
			if savedHash != hash {
				return ErrConflict
			}
			receipt.Duplicate = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := lock(ctx, tx, "alert:"+fingerprint); err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		if event.OccurredAt.Before(now.Add(-maxAge)) || event.OccurredAt.After(now.Add(time.Minute)) {
			return ErrEventTime
		}
		var alert shared.Alert
		err = tx.QueryRow(ctx, `SELECT body FROM alerts WHERE tenant_id=$1 AND fingerprint=$2 AND first_seen>$3
			AND body->>'status' != 'RESOLVED' ORDER BY first_seen DESC LIMIT 1 FOR UPDATE`,
			event.Tenant, fingerprint, now.Add(-window)).Scan(&alert)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			alert = shared.Alert{ID: alertID, Tenant: event.Tenant, Service: event.Service, Rule: "RUN-001",
				Severity: shared.High, Coverage: "simulated", Status: shared.Open, FirstSeen: now, LastSeen: now, Count: 1, Version: 1}
			_, err = tx.Exec(ctx, `INSERT INTO alerts VALUES ($1,$2,$3,$4,$5,$6)`, alert.ID,
				alert.Tenant, alert.Service, fingerprint, now, alert)
		case err == nil:
			alert.Count++
			alert.Version++
			alert.LastSeen = now
			_, err = tx.Exec(ctx, `UPDATE alerts SET body=$3 WHERE tenant_id=$1 AND id=$2`, alert.Tenant, alert.ID, alert)
		}
		if err != nil {
			return err
		}
		receipt.AlertID = alert.ID
		_, err = tx.Exec(ctx, `INSERT INTO runtime_events VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			actor.Source, event.ID, event.Tenant, event.Service, event.Deployment, hash, now, event, alert.ID)
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor, "runtime_event.accepted", event.ID, alert.ID)
	})
	return receipt, err
}

var ErrEventTime = errors.New("event time outside acceptance window")

func (s Store) Assessment(ctx context.Context, tenant shared.TenantID, id string) (shared.Assessment, error) {
	var result shared.Assessment
	err := s.Pool.QueryRow(ctx, `SELECT result FROM assessments WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&result)
	return result, lookupError(err)
}

func (s Store) Alert(ctx context.Context, tenant shared.TenantID, id string) (shared.Alert, error) {
	var result shared.Alert
	err := s.Pool.QueryRow(ctx, `SELECT body FROM alerts WHERE tenant_id=$1 AND id=$2`, tenant, id).Scan(&result)
	return result, lookupError(err)
}

func lookupError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrMissing
	}
	return err
}

func history[T shared.Assessment | shared.Alert](ctx context.Context, pool *pgxpool.Pool, query string, tenant shared.TenantID, service shared.ServiceID, cursor shared.Cursor, limit int) ([]T, error) {
	rows, err := pool.Query(ctx, query, tenant, service, cursor.Time, cursor.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]T, 0, limit)
	for rows.Next() {
		var result T
		if err := rows.Scan(&result); err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, rows.Err()
}

func (s Store) Assessments(ctx context.Context, tenant shared.TenantID, service shared.ServiceID, cursor shared.Cursor, limit int) ([]shared.Assessment, error) {
	return history[shared.Assessment](ctx, s.Pool, `SELECT result FROM assessments WHERE tenant_id=$1
		AND ($2='' OR service_id=$2) AND ($4='' OR (evaluated_at,id)<($3,$4))
		ORDER BY evaluated_at DESC,id DESC LIMIT $5`, tenant, service, cursor, limit)
}

func (s Store) Alerts(ctx context.Context, tenant shared.TenantID, service shared.ServiceID, cursor shared.Cursor, limit int) ([]shared.Alert, error) {
	return history[shared.Alert](ctx, s.Pool, `SELECT body FROM alerts WHERE tenant_id=$1
		AND ($2='' OR service_id=$2) AND ($4='' OR (first_seen,id)<($3,$4))
		ORDER BY first_seen DESC,id DESC LIMIT $5`, tenant, service, cursor, limit)
}

func (s Store) ChangeAlert(ctx context.Context, actor shared.Principal, id string, version int64, status shared.AlertStatus, reason string) (shared.Alert, error) {
	var result shared.Alert
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT body FROM alerts WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, actor.Tenant, id).Scan(&result)
		if err != nil {
			return lookupError(err)
		}
		if result.Version != version || !canTransition(result.Status, status) {
			return ErrConflict
		}
		result.Status = status
		result.Version++
		_, err = tx.Exec(ctx, `UPDATE alerts SET body=$3 WHERE tenant_id=$1 AND id=$2`, actor.Tenant, id, result)
		if err != nil {
			return err
		}
		return audit(ctx, tx, actor, "alert."+string(status), id, reason)
	})
	return result, err
}

func canTransition(from, to shared.AlertStatus) bool {
	return from == shared.Open && to == shared.Acknowledged || from == shared.Acknowledged && to == shared.Resolved
}

func (s Store) RecordSimulation(ctx context.Context, actor shared.Principal, id string, request shared.SimulationRequest) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var exists bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM alerts WHERE tenant_id=$1 AND id=$2)`, actor.Tenant, id).Scan(&exists)
		if err != nil {
			return err
		}
		if !exists {
			return ErrMissing
		}
		return audit(ctx, tx, actor, "alert.simulated."+string(request.Action), id, request.Reason)
	})
}

func (s Store) RecordPolicySimulation(ctx context.Context, actor shared.Principal, resource shared.Resource, reason string) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var exists bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM deployments
			WHERE tenant_id=$1 AND service_id=$2 AND deployment_id=$3)`,
			actor.Tenant, resource.Service, resource.Deployment).Scan(&exists)
		if err != nil {
			return err
		}
		if !exists {
			return ErrMissing
		}
		return audit(ctx, tx, actor, "policy.simulated", string(resource.Deployment), reason)
	})
}

func (s Store) Audit(ctx context.Context, tenant shared.TenantID) ([]shared.AuditEntry, error) {
	rows, err := s.Pool.Query(ctx, `SELECT actor_id,action,resource_id,reason,created_at FROM audit_log WHERE tenant_id=$1 ORDER BY id DESC LIMIT 50`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []shared.AuditEntry{}
	for rows.Next() {
		var entry shared.AuditEntry
		if err := rows.Scan(&entry.Actor, &entry.Action, &entry.ResourceID, &entry.Reason, &entry.CreatedAt); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}
