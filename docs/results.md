# Local verification results

The local verification used Go 1.25.1 on Windows amd64 and a disposable PostgreSQL 18 cluster bound to loopback.

| Check | Result |
|---|---|
| Go build, vet and unit tests | Passed |
| OpenAPI lint | Passed with the CI-pinned Redocly CLI |
| PostgreSQL integration | Passed for repeatable migrations, tenant isolation, concurrent idempotent admission and event replay, write rollback, alert window rollover and audited alert transitions |
| Live PowerShell demo | Safe web and port-only fixtures returned `ALLOW`, privileged returned `DENY`, VPN indicators returned `REVIEW`, event replay reused its original alert and response simulation wrote an audit entry |
| Policy microbenchmark | 54–62 ns/op for the pre-normalized safe fixture over three Go benchmark runs on an Intel Core i7-8665U |
| End-to-end admission baseline | 5.7 ms p50 and 49.7 ms p99 across 100 sequential, uniquely keyed HTTP submissions on loopback |

The end-to-end timings use nearest-rank percentiles and include the PowerShell client, the API and a PostgreSQL commit. The microbenchmark excludes normalization, HTTP and storage. Neither measurement represents multi-tenant production load.

Hosted smoke testing, rollback verification and GitHub CI results remain open. Docker and a compatible C compiler were unavailable locally, so the container build, container scans and race detector need verification on the Linux CI runner.
