#!/bin/sh
# Bounded exec burst → bağımsız PID ground truth → EMBRA timeline/health.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

exec go run ./cmd/embra-load-validate "$@"
