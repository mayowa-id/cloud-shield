# Cloud Shield

Cloud Shield evaluates supplied deployment configuration against versioned Go rules. It stores admission decisions and audit history in PostgreSQL and correlates synthetic runtime events into tenant-scoped alerts.

See the [implementation plan](IMPLEMENTATION_PLAN.md), [API contract](docs/openapi.yaml), [architecture and operations notes](docs/operations.md) and [local verification results](docs/results.md).

## Run the local demo

Use Go 1.25, PowerShell and Docker with Compose, or substitute a local PostgreSQL instance. Set `DATABASE_URL` to the local instance's connection string when using your own database.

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

From a second shell, run `./scripts/demo.ps1`. It checks four admission decisions, replays a synthetic event, correlates another event and prints the alert and audit history. By default the API listens on `127.0.0.1:8080`.

## Verify

```powershell
go test ./...
$env:TEST_DATABASE_URL = $env:DATABASE_URL
go test -count=1 -v ./...
go vet ./...
```

The integration test creates and drops an isolated schema. Point it at a disposable database with schema creation privileges. Go's race detector requires a supported C toolchain. CI runs it with PostgreSQL on Linux.

On Windows, if the local execution policy blocks repository scripts, run the script with a process-scoped setting such as `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/demo.ps1`.

## Configuration

| Setting | Value |
|---|---|
| `DATABASE_URL` | Required connection string |
| `PRINCIPALS_FILE` | Required credential file for serving. Generate local credentials with the demo script. |
| `POLICY_FILE` | Defaults to `policies/demo-v1.json`. Change the version when changing policy content. |
| `HOST`, `PORT` | Default to `127.0.0.1` and `8080` |
| `ALLOW_FIXTURES` | Defaults to false. Enabling it requires a loopback bind. |

## Scope

The MVP uses static scoped principals and a seeded workload registry. Admission evaluates supplied effective settings, and runtime alerts carry simulated coverage. Operator actions update alert state and audit history. Live deployment hooks, runtime sensors, control-plane actions and production policy governance require a separate platform integration.
