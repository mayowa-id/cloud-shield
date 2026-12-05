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

If another service owns local port 55432, set `CLOUD_SHIELD_POSTGRES_PORT` before running Docker Compose. Use the same port in `DATABASE_URL` and `TEST_DATABASE_URL`.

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
| `PRINCIPALS_FILE` | Path to a readable credential file. Set this or `PRINCIPALS_JSON`. |
| `PRINCIPALS_JSON` | Credential JSON array supplied through a runtime secret environment variable. |
| `POLICY_FILE` | Defaults to `policies/demo-v1.json` |
| `HOST`, `PORT` | Default to `127.0.0.1` and `8080` |
| `ALLOW_FIXTURES` | Defaults to false. Enabling it requires a loopback bind. |

Run `go test ./...` for unit tests and `go vet ./...` for static checks. To include PostgreSQL integration tests, set `TEST_DATABASE_URL` to a disposable database with schema creation privileges. CI runs race tests on Linux, where a compatible C toolchain is available.

## Try the deployment gate

For the browser demo, run `go run ./cmd/server` and open `http://127.0.0.1:18085`. The page runs the same four presets through the bundled Go policy and displays the local Docker isolation evidence. It needs no credentials or database.

To publish the browser demo, import the repository into Vercel, select `dev` as the production branch, and use the repository root. The Go preset in `vercel.json` picks up `cmd/server/main.go`. Leave the build command on its default and leave environment variables empty. [Vercel Go runtime](https://vercel.com/docs/functions/runtimes/go)

Start the API using the local setup above. From a second terminal, run:

```powershell
go run ./cmd/admission-fixture -scenario safe
go run ./cmd/admission-fixture -scenario privileged
go run ./cmd/admission-fixture -scenario vpn
go run ./cmd/admission-fixture -scenario port-only
```

Expect `STARTED`, `BLOCKED`, `HELD`, and `STARTED` in that order. `fixture_started` reports whether the simulated start callback ran. The fixture uses the assessor credential from `principals.json` and sends requests to `http://127.0.0.1:8080`. Use `-api`, `-principals`, or `-policy` when your local settings differ.

The adapter requires a fresh decision for the same tenant, service, deployment, expected policy version, image digest, and effective configuration. It resolves the configuration again before invoking start. Use the same attempt key for a retry with identical input, and a new key for a new admission after expiry or a configuration change.

The fixture exercises the deployment gate without launching a container. Pass `-shadow` to record the same decision without invoking the simulated start callback.

## Run a portable pre-deploy check

Build the Go command and configure `CLOUD_SHIELD_TOKEN` as a CI secret. Feed it the effective metadata produced by your deployment controller. Use the binary directly so the shell receives its original exit code:

```sh
go build -o deployment-check ./cmd/deployment-check
./deployment-check -api "$ASSESSMENT_API" -policy demo-v1 -key "$DEPLOYMENT_ATTEMPT" < effective-config.json
```

The check defaults to shadow mode and writes the assessment as JSON. A valid assessment exits `0` in shadow mode. Run with `-enforce` to let only `ALLOW` exit `0`. `REVIEW` exits `2`, `DENY` exits `3`, and invalid or unavailable assessments exit `1` in either mode.

The deployment controller owns startup. It must pin the evaluated digest and settings, recheck freshness and the approved policy version at launch, and treat retries of the same attempt idempotently. Runtime network controls enforce isolation between workloads and protected services.

## Verify the reference network boundary

From a shell with Docker Compose, run `sh scripts/check-isolation.sh`. It starts three unprivileged test services on separate internal networks, verifies that same-tenant traffic succeeds, and checks that tenant A cannot reach tenant B or the mock protected service by IP. The script checks both target services from their own networks before testing isolation and removes the temporary stack afterward. [Docker Compose networks](https://docs.docker.com/reference/compose-file/networks/)

## Troubleshooting

- Check `/healthz` for process liveness and `/readyz` for database connectivity. The service registers the immutable bundle before accepting requests.
- Use the response request ID to locate JSON logs. Request bodies, tokens and raw database errors are excluded.
- After a transient `503`, retry the assessment with its original idempotency key, or replay the event with its original source, ID and body. Use a new assessment key for a fresh decision.
- A policy version is bound to its file checksum. Deploy a fresh version for modified policy content. Roll back by redeploying a previous known bundle and use new request keys for fresh evaluations.
- Run migrations before upgrading to a build that records policy activations. Give the runtime database role insert and select access to policy activation history and usage on its identity sequence.
- Run the migration command with a schema-owner credential. In shared staging grant the application account read/insert on registry-independent records it writes, read access to the registry, update access to alerts, and only insert/select plus sequence usage for audit. Retain schema ownership outside the application account.
- Back up PostgreSQL before schema changes and verify restoration into an isolated database. Keep deployment and migration rollback decisions separate in the release checklist.

## Hosting sequence

Build the container with the Git commit as `BUILD_VERSION`. Use a staging service with `ALLOW_FIXTURES=false`, provision a service-reachable database, run migrations before the web process starts, and supply credentials through the environment's secret configuration. Configure the health check for `/healthz` and verify readiness independently. Verify authenticated routes with staging-only credentials and use the previous service revision to check rollback.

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
