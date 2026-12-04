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

## Troubleshooting

- Check `/healthz` for process liveness and `/readyz` for database connectivity. The service registers the immutable bundle before accepting requests.
- Use the response request ID to locate JSON logs. Request bodies, tokens and raw database errors are excluded.
- After a transient `503`, retry the assessment with its original idempotency key, or replay the event with its original source, ID and body. Use a new assessment key for a fresh decision.
- A policy version is bound to its file checksum. Deploy a fresh version for modified policy content. Roll back by redeploying a previous known bundle and use new request keys for fresh evaluations.
- Run the migration command with a schema-owner credential. In shared staging grant the application account read/insert on registry-independent records it writes, read access to the registry, update access to alerts, and only insert/select plus sequence usage for audit. Retain schema ownership outside the application account.
- Back up PostgreSQL before schema changes and verify restoration into an isolated database. Keep deployment and migration rollback decisions separate in the release checklist.

## Hosting sequence

Build the container with the Git commit as `BUILD_VERSION`. Use a staging service with `ALLOW_FIXTURES=false`, provision a service-reachable database, run migrations before the web process starts, and supply credentials through the platform's secret configuration. Configure the platform health check for `/healthz` and verify readiness independently. Verify authenticated routes with staging-only credentials and use the previous service revision to check rollback. See the [Naijacloud web service guide](https://naijacloud.com/docs/deploy/web-services).

The local prototype uses a per-process fixed-window request quota. Shared deployments should apply ingress quotas across instances. Decisions expire after five minutes. An eventual orchestrator must verify the decision's scope, image and effective configuration again before starting the workload.
