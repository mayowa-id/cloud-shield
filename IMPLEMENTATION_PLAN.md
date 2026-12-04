# Cloud Shield implementation plan

**Planning baseline:** 4 December 2026. The Cloud Shield repository has no commits or application files. The attached NaijaShield specification is the product reference. Cloud Shield is the working project name and Naijacloud is the proposed hosting and integration platform.

## 1. Delivery target

Build a Go service that evaluates deployment metadata against a versioned policy, persists explainable decisions in PostgreSQL, and turns synthetic runtime events into deduplicated alerts. Use fixture identities and a seeded two-tenant registry to demonstrate the trust boundaries locally. Package the same binary for ordinary, unprivileged web hosting.

| Priority | Deliverable | Completion evidence |
|---|---|---|
| P0 | Service bootstrap, authenticated admission, versioned rules | Health checks and reproducible `ALLOW`, `DENY` and `REVIEW` responses |
| P0 | PostgreSQL, tenant-scoped history and audit | Restart preserves records, cross-tenant reads fail, retries preserve one decision |
| P0 | Synthetic event ingest and alert correlation | Replay yields one event and one alert occurrence, distinct related events correlate |
| P0 | CI, local demo, deployment package and runbook | Green checks, repeatable walkthrough and a documented hosting path |
| P1 | Operator workflow, policy simulation, exceptions and metrics | Audited alert transitions, versioned policy changes, and measurable service health |
| P2 | Platform discovery and authorized shadow admission | Platform-approved contract and staging evidence for a production decision |

Use one Go binary and PostgreSQL for the MVP. Run the policy engine in process, use versioned policy files in Git and use PostgreSQL transactions for durable writes. A fixture runner and a scripted walkthrough cover operator-facing demo needs. A dashboard and notifications can follow once the API and workflow stabilize.

## 2. Milestones and dependencies

The estimates are planning ranges for one engineer with Go and PostgreSQL experience. They exclude platform access, reviews and external provisioning. The local P0 slice is approximately 11–17 engineer-days. Hosting and platform discovery can proceed independently once their prerequisites are available.

| Milestone | Effort | Depends on | Exit condition |
|---|---:|---|---|
| M0. Scaffold and contracts | 1–2 days | Empty repository | Service starts, CI runs, fixtures and contracts are agreed |
| M1. Admission evaluation | 2–3 days | M0 | Canonical input and policy decisions pass table-driven tests |
| M2. Durable admission and tenant isolation | 3–4 days | M1 | Transaction, idempotency and isolation tests pass against PostgreSQL |
| M3. Synthetic runtime alerts | 3–4 days | M2 | Replay, correlation and rollback pass under concurrent ingest |
| M4. Release verification and demo | 2–4 days | M3 | Clean checkout reproduces the demo, release image passes smoke tests |
| M5. Operator workflow and governance | 3–5 days | M4 | Operators can triage alerts and simulate policy changes with audit history |
| M6. Naijacloud integration discovery | Platform-dependent | Local MVP and platform owners | Signed-off staging contract and shadow-mode exit criteria |

### M0. Scaffold and contracts

1. Initialize the Go module, pin the toolchain in CI, and add `cmd/api`, `internal/{config,httpapi,identity,policy,assessment,events,alerts,store}`, `migrations`, `policies`, `testdata` and `docs` as needed. Use the standard HTTP server, structured logging and a PostgreSQL driver with transaction support.
2. Add environment validation, graceful shutdown, HTTP timeouts and request IDs. Serve `/healthz` for liveness, `/readyz` for database and policy availability, and `/version` for build commit and active policy version. Keep readiness failures generic.
3. Add a local Compose database and checked-in configuration examples. Supply PowerShell-compatible commands alongside Compose and Go commands so the demo runs from the current workspace.
4. Draft OpenAPI for assessment, runtime-event and alert routes. Seed two tenants, two services and deployment/source mappings. Keep fixture credentials environment-specific and use distinct assessor, event writer, reader and operator scopes. Bind tenant, service and source authority to the authenticated principal and registry.
5. Record decisions about metadata authority, unknown values, error handling and transaction boundaries in short architecture decision records.

### M1. Admission evaluation

1. Create request and domain types for workload identity, pinned image digest, effective container settings, signal provenance and schema version. Validate IDs, enums, digest format, ports and body sizes. Preserve explicit unknown effective values. Use stable ordering for set-like fields and hash the canonical input after validation.
2. Load an immutable, validated Git-versioned policy at startup. Implement `SEC-001` through `SEC-005` for confirmed privileged settings, unauthorized host mounts, host namespace sharing, prohibited capabilities and runtime socket exposure. Return stable findings with rule ID, risk, confidence, redacted evidence and remediation.
3. Resolve `SEC-006` as an assessment error when required effective metadata or the image digest is unavailable. Evaluate complete inputs using `DENY > REVIEW > ALLOW`. Treat malformed input as `400`, inconsistent or incomplete effective input as `422`, and unavailable policy or storage as `503`. Error bodies include a stable code and request ID.
4. Implement `POL-001` review for meaningful, fixture-supplied service indicators. Let `POL-002` add supporting evidence when corroborated. A typical VPN port by itself leaves the admission result unchanged. An `ALLOW` states the policy version and covered inputs.
5. Validate the engine with safe web, privileged, mount, namespace, capability, runtime socket, VPN-indicator, port-only and missing-metadata fixtures. Verify identical normalized input and policy produce identical findings and config hashes. Inject the clock at the service boundary for timestamps and expiry tests.

### M2. Durable admission and tenant isolation

1. Add migrations for tenants, services, deployments, bundles, assessments, findings and audit. Enforce tenant-aware relationships in the database and include tenant scope in every request-path query. Separate migration privileges from runtime privileges and make audit records append-only for the application role.
2. Implement `POST /v1/assessments`. Store the assessment, findings and audit entry in one transaction before returning success. Persist the policy version, input hash, image digest or deployment binding, sanitized input snapshot, evaluated time and expiration. Use a configurable five-minute demo decision TTL. Retain the original record for replay and history after expiration.
3. Scope `Idempotency-Key` uniqueness to caller and tenant. Store the canonical request hash alongside the committed result. Identical retries return the original assessment ID and result, including after a policy update. Changed requests using the same key return `409`. Concurrent submissions must converge on the same outcome across service instances.
4. Implement assessment detail and list endpoints with stable cursor pagination by timestamp and ID. Bind cursor use to the authorized scope and filters. Use `401` for missing credentials, `403` for role or submitted-scope violations and `404` for records outside read scope. Test both lookup and listing across tenants.
5. Exercise empty-database migration, upgrades, process restart, transaction rollback and storage failure. A failed write returns an error and leaves no partial record.

### M3. Synthetic runtime alerts

1. Implement `POST /v1/runtime-events` for registered fixture identities in the local environment. Derive source and workload scope from identity and registry mappings. Validate size, event type, timestamps and approved attributes. Generate fixture timestamps at demo time and use generic target classifications.
2. Add runtime event, alert and alert-event link tables. Scope source IDs globally and enforce uniqueness on `(source_id, event_id)`. Return the original event reference for identical retries and `409` if a repeated ID carries different normalized content.
3. Start with `RUN-001` from a synthetic protected-service access event. Compute the correlation fingerprint from tenant, service, rule and target class. Use a configurable five-minute window measured from the first accepted event using server receipt time. Serialize writes per fingerprint in PostgreSQL so requests at a window boundary have one consistent outcome. Preserve the original event time separately.
4. Commit the event, alert update, evidence link and audit in one transaction. Increment the occurrence count only for new linked events. Each new window can open another alert while older alerts retain their lifecycle and evidence. Return success after commit so a failed transaction can be safely retried.
5. Expose tenant-scoped alert list and detail. Include source coverage, occurrence count and bounded evidence. Add concurrent duplicate, changed-payload, cross-tenant, expired-window and transaction-failure tests. Model any demo response as an audited simulation with no actuator credentials.

### M4. Release verification and demo

1. Build a minimal non-root container image and gate merges on formatting, vet, static checks, unit tests, race tests, PostgreSQL integration tests, migration and OpenAPI validation, image build and dependency and secret scans. Pin CI actions and build inputs. Verify both process liveness and database-backed readiness.
2. Add redacted request logging for assessment, event and alert outcomes. Record a baseline for evaluation and end-to-end admission latency, including methodology and sample size. Treat the attachment's 25 ms rule-evaluation and 100 ms admission p99 figures as provisional targets until measured.
3. Run the local demo from a clean checkout. Show the safe web assessment, privileged denial, VPN review and port-only case. Replay one synthetic event, submit a distinct event in the same window, then show the alert count, audit history and cross-tenant access checks.
4. Package the run instructions, OpenAPI, threat model, architecture, operations and rollback runbook, limitations, demo script and test evidence. Include CI and deployment references when available.
5. For hosted staging, connect the release branch or image through Naijacloud's web-service workflow. Verify the listening port and health-check settings in the chosen environment. Supply config via environment variables and use a service-reachable PostgreSQL instance if hosting the full demo. Keep locally generated telemetry in the local demo and restrict access to hosted assessment and alert routes. Begin with an unprivileged health/version smoke deployment if hosted database access is pending. Record build logs, HTTPS smoke results and a rollback check. Confirm account access and costs before provisioning. [Naijacloud quickstart](https://naijacloud.com/docs/quickstart) · [Web service deployment and rollback](https://naijacloud.com/docs/deploy/web-services)

### M5. Operator workflow and governance

- Add acknowledge and resolve endpoints with tenant-scoped operator roles, a resolution reason, version checks and transactional audit. Keep investigation and simulated response history visible in alert detail.
- Add administrator-only policy simulation and version comparison using the same evaluator. Persist policy bundle checksums and audit activations. Roll back by reactivating a known version while preserving historical decisions.
- Add narrowly scoped, expiring and approved exceptions with explicit eligible rules and an audit trail. Cover expiry, concurrent updates and policy rollback in tests.
- Add restricted metrics for request outcomes, evaluation latency, ingest errors and duplicate rates. Keep tenant IDs and other high-cardinality identifiers out of metric labels. Agree on raw-event and audit retention before enabling cleanup in a shared environment.

### M6. Naijacloud discovery and staging

- Confirm the workload runtime, authoritative metadata and deployment hook, existing tenant isolation, workload identity, acceptable-use definitions and exception policy with the platform team. Confirm alert ownership, telemetry coverage, retention, admission latency and outage behavior.
- Build an adapter contract for authenticated effective metadata, tenant/workload identity, image digest and config hash. Define where the orchestrator rechecks those bindings and decision freshness before startup. Choose fail behavior with platform owners and exercise it in staging.
- Run authorized shadow admission on designated staging workloads and measure policy disagreement, false positives, integration latency and failure handling. Obtain sign-off on promotion thresholds and rollback criteria. Extend runtime telemetry only after ownership, permissions and data handling are agreed. Any live enforcement belongs to a separately reviewed platform release with scoped authority, operator approval, outcome verification and rollback.

## 3. Acceptance checks

| Check | Required result |
|---|---|
| Admission decisions | Safe fixture allows, each confirmed hard restriction denies with its rule, VPN evidence leads to review, port alone leaves verdict unchanged |
| Input and dependency failures | Invalid input, unknown required metadata, broken policy and unavailable storage return documented errors without a successful decision |
| Durable decisions | Assessment, findings and audit commit together and remain queryable after restart |
| Assessment retry | Concurrent identical requests produce one durable assessment, changed request with same key returns `409` |
| Tenant and role separation | Detail, history, cursor, writes and alert actions respect caller scope for both seeded tenants |
| Runtime replay | Replaying one event under concurrency creates one stored event, one link and one alert occurrence |
| Runtime grouping | Distinct matching events in the window increment the same alert, later events open a new window, distinct tenants never correlate |
| Policy history | A bundle change affects new assessments, historical decisions and exact retries retain the original version |
| Alert workflow | Authorized transitions update the alert and audit atomically, stale transitions return `409`, simulated responses have no live effect |
| Release | A clean checkout runs the scripted P0 demo and CI passes. Hosted smoke and rollback evidence are recorded once the staging environment is available |

## 4. First pull request

Create the Go module and API entry point, document bootstrap commands, add structured logging and `/healthz` and `/version`, wire basic CI, and check in the admission and event fixture shapes. Follow with the pure policy evaluator, then add PostgreSQL before enabling durable assessment creation. This gives each pull request a runnable or independently testable result.
