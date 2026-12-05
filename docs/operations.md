# Architecture and operations

```mermaid
flowchart LR
    A[Scoped assessor] --> B[HTTP validation]
    B --> C[Versioned Go rules]
    C --> D[(PostgreSQL)]
    E[Synthetic event source] --> B
    B --> F[Correlation transaction]
    F --> D
    G[Tenant operator] --> B
    B --> D
```

The workload registry binds tenant, service and deployment IDs. Event sources have explicit workload mappings. Read queries always use the tenant from the authenticated principal. PostgreSQL serializes matching idempotency keys and alert fingerprints, and writes the associated audit item with the resource change. Findings are stored in the immutable assessment JSON. Each stored event directly references one alert because the initial runtime rule emits at most one alert per event.

## Local setup

Run these commands from the repository root with Go 1.27.4 or newer, PowerShell, and Docker Compose. If you already have a local PostgreSQL instance, use its connection string and run `testdata/seed.sql` there.

```powershell
docker compose up -d --wait postgres
$env:DATABASE_URL = 'postgres://cloudshield:local-demo-only@127.0.0.1:55432/cloudshield?sslmode=disable'
go run ./cmd/cloud-shield migrate
Get-Content -Raw ./testdata/seed.sql | docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U cloudshield -d cloudshield
./scripts/new-demo-principals.ps1
$env:PRINCIPALS_FILE = (Resolve-Path ./principals.json).Path
$env:ALLOW_FIXTURES = 'true'
go run ./cmd/cloud-shield serve
```

Run `./scripts/demo.ps1` in a second terminal. If Windows blocks repository scripts, you can run a script with a process-scoped setting such as `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/demo.ps1`.

| Setting | Value |
|---|---|
| `DATABASE_URL` | Required PostgreSQL connection string |
| `PRINCIPALS_FILE` | Required credential file for serving |
| `POLICY_FILE` | Defaults to `policies/demo-v1.json` |
| `HOST`, `PORT` | Default to `127.0.0.1` and `8080` |
| `ALLOW_FIXTURES` | Defaults to false. Enabling it requires a loopback bind. |

Run `go test ./...` for unit tests and `go vet ./...` for static checks. To include PostgreSQL integration tests, set `TEST_DATABASE_URL` to a disposable database with schema creation privileges. CI runs race tests on Linux, where a compatible C toolchain is available.

## Troubleshooting

- Check `/healthz` for process liveness and `/readyz` for database connectivity. The service registers the immutable bundle before accepting requests.
- Use the response request ID to locate JSON logs. Request bodies, tokens and raw database errors are excluded.
- After a transient `503`, retry the assessment with its original idempotency key, or replay the event with its original source, ID and body. Use a new assessment key for a fresh decision.
- A policy version is bound to its file checksum. Deploy a fresh version for modified policy content. Roll back by redeploying a previous known bundle and use new request keys for fresh evaluations.
- Run migrations before upgrading to a build that records policy activations. Give the runtime database role insert and select access to policy activation history and usage on its identity sequence.
- Run the migration command with a schema-owner credential. In shared staging grant the application account read/insert on registry-independent records it writes, read access to the registry, update access to alerts, and only insert/select plus sequence usage for audit. Retain schema ownership outside the application account.
- Back up PostgreSQL before schema changes and verify restoration into an isolated database. Keep deployment and migration rollback decisions separate in the release checklist.

## Hosting sequence

Build the container with the Git commit as `BUILD_VERSION`. Use a staging service with `ALLOW_FIXTURES=false`, provision a service-reachable database, run migrations before the web process starts, and supply credentials through the platform's secret configuration. Configure the platform health check for `/healthz` and verify readiness independently. Verify authenticated routes with staging-only credentials and use the previous service revision to check rollback. See the [Naijacloud web service guide](https://naijacloud.com/docs/deploy/web-services).

The local prototype uses a per-process fixed-window request quota. Shared deployments should apply ingress quotas across instances. Decisions expire after five minutes. An eventual orchestrator must verify the decision's scope, image and effective configuration again before starting the workload.

## Policy previews and monitoring

- Grant `policy_admin` to a tenant-scoped administrator. Submit a registered deployment's assessment input and a candidate policy version and capability list to `POST /v1/policies/simulate`. Review both decisions, rule findings and bundle checksums. The audit entry records the actor, deployment, candidate checksum and both decisions. The active bundle remains the one configured at startup.
- Grant `monitor` to a dedicated scraper identity. Scrape `GET /metrics` with its bearer credential. Request counts are grouped by HTTP status class, admission evaluation reports count and total duration, and runtime ingest reports accepted events, duplicates and errors after authorization. The process uses fixed labels and metrics reset on restart.
- Grant `policy_audit` to platform auditors. `GET /v1/policies/activations` lists the 50 most recent service starts with the build, policy version, checksum, and activation time. Each replica records its own start. Use `/version` to verify the bundle on the instance answering a request. A rollback creates a new activation entry for the previous bundle.

For a local preview, take the registered workload in `testdata/assessment.json`, set its added capabilities to `["NET_RAW"]`, wrap it in `input`, and submit it with this `candidate` object:

```json
{
  "version": "demo-v2.preview",
  "prohibited_capabilities": ["NET_ADMIN", "SYS_ADMIN", "NET_RAW"]
}
```

With the default active bundle, the active decision is `ALLOW` and the candidate is `DENY` with finding `SEC-004`. The audit record identifies the reviewed configuration and both bundle checksums.
