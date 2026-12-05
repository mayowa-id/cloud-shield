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

## Linux release checks

The initial image built under WSL Docker and passed liveness, readiness, version and authenticated metrics checks as UID 65532. Go 1.25.14 on Linux passed the race-enabled suite with disposable PostgreSQL 17, including the policy comparison and metrics authorization tests. The policy comparison test also confirmed that a candidate does not replace the active bundle. The Trivy source scan reported no secret findings.

The initial image scan reported 7 high-severity Alpine package findings and 18 high-severity Go binary findings. The release changes use Go 1.27.4, pgx 5.11.0, updated transitive libraries and a scratch runtime with the CA certificate bundle. The upgraded Go suite passed against PostgreSQL 18, along with vet, module checksum verification and a static Linux amd64 cross-build. WSL stopped returning output during the patched image build and vulnerability database download. Rerun the image smoke and vulnerability checks before release.

Hosted smoke testing, rollback verification and GitHub CI results remain open.

The PostgreSQL integration suite also passed for policy activation history. It verified that reactivating a previous bundle added a new history entry, a conflicting checksum left history intact, and the platform audit scope was required to read the endpoint.
