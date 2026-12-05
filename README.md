# Cloud Shield

Cloud Shield checks container settings against deployment policies and explains whether a workload should be allowed, reviewed, or denied. It keeps decisions and audit history in PostgreSQL and uses simulated events to demonstrate runtime alerts.

## Try it locally

Follow the [local setup guide](docs/operations.md#local-setup) with Go 1.27.4, PowerShell, and PostgreSQL. Once the API is running, see the decisions and alerts in action:

```powershell
./scripts/demo.ps1
```

[API reference](docs/openapi.yaml) · [Test and release status](docs/results.md)

For the reviewer-facing browser demo, run `go run ./cmd/server` and open `http://127.0.0.1:18085`.
