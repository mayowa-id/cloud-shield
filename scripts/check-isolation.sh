#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
project=cloud-shield-isolation-$$

compose() {
    docker compose -p "$project" -f "$root/compose.isolation.yaml" "$@"
}

trap 'compose down' EXIT
compose up -d --wait --wait-timeout 40

address() {
    container=$(compose ps -q "$1")
    [ -n "$container" ]
    ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$container")
    [ -n "$ip" ]
    printf '%s\n' "$ip"
}

tenant_b=$(address tenant-b)
protected=$(address protected)

compose run --rm --no-deps tenant-a wget -q -T 2 -O /dev/null http://tenant-a:8080/ready
compose exec -T tenant-b wget -q -T 2 -O /dev/null "http://$tenant_b:8080/ready"
compose exec -T protected wget -q -T 2 -O /dev/null "http://$protected:8080/ready"

expect_block() {
    # Probe the known address to check routing even if service DNS is isolated.
    if compose exec -T tenant-a wget -q -T 2 -O /dev/null "http://$1:8080/ready"; then
        printf 'Unexpected reachability from tenant A to %s\n' "$2" >&2
        exit 1
    fi
    # Keep a successful control probe on the same caller after each denied path.
    compose exec -T tenant-a wget -q -T 2 -O /dev/null http://tenant-a:8080/ready
    printf 'Blocked: tenant A to %s\n' "$2"
}

expect_block "$tenant_b" "tenant B"
expect_block "$protected" "protected service"
printf 'Allowed: traffic within tenant A\n'
