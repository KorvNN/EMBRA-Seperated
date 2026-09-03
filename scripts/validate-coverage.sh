#!/bin/sh
# Güvenli collector sözleşme doğrulaması. Probe süreçleri gerçek syscall
# dönüşünü ground truth olarak üretir; embra-validate ham EMBRA event'iyle
# PID/type/qualifier/outcome/errno/fingerprint düzeyinde karşılaştırır.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

exec go run ./cmd/embra-validate "$@"
