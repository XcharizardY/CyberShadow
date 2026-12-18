#!/usr/bin/env bash
# Run the backend suite in an isolated Linux container. See docs/operations/deployment.md.
set -euo pipefail

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
image="cybershadow-tests:py313"

if ! command -v docker >/dev/null 2>&1; then
    echo "Docker is required for the Linux test runner." >&2
    exit 1
fi
if ! docker info >/dev/null 2>&1; then
    echo "Docker is not running. Start Docker Desktop (or the Docker daemon), then retry." >&2
    exit 1
fi

mask_files=()
isolation_args=()
cleanup() {
    if [ "${#mask_files[@]}" -gt 0 ]; then
        rm -f -- "${mask_files[@]}"
    fi
}
trap cleanup EXIT

# The checkout is mounted read-only, but the host's secrets and live database must not be visible at all.
for relative in .env .env.local .env.company deploy/company/.env.company; do
    if [ -f "$repo/$relative" ]; then
        mask=$(mktemp)
        mask_files+=("$mask")
        isolation_args+=(--mount "type=bind,source=$mask,target=/workspace/$relative,readonly")
    fi
done
for relative in data backend/data; do
    if [ -d "$repo/$relative" ]; then
        isolation_args+=(--tmpfs "/workspace/$relative:rw,size=64m")
    fi
done

docker build -f "$repo/Dockerfile.test" -t "$image" "$repo"
docker run --rm \
    --read-only \
    --network none \
    --tmpfs /tmp:rw,exec,size=1g \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e HOME=/tmp \
    -u 10001:10001 \
    -v "$repo:/workspace:ro" \
    -w /workspace \
    "${isolation_args[@]}" \
    "$image" \
    python -m pytest -q --basetemp=/tmp/pytest "$@"
