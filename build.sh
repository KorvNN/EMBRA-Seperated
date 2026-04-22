#!/usr/bin/env bash
#
# EMBRA derleme scripti — kaynak kodda değişiklik yaptıktan sonra hem Go
# binary'sini (bin/embra) hem de Next.js statik web arayüzünü (frontend/out)
# tek komutta derler; böylece :8080 güncel kodu servis eder.
#
# Kullanım:
#   ./build.sh          # ikisini de derle (web + binary)
#   ./build.sh web      # yalnız frontend statik export'u
#   ./build.sh bin      # yalnız Go binary'si
#
# Not: eBPF programı için (sudo ./bin/embra -events) derleme sonrası
# backend'i elle yeniden başlatman gerekir — bu script çalışan süreci
# yeniden başlatmaz.

set -euo pipefail

# Script nerede olursa olsun repo kökünden çalış.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# Renkli çıktı (terminal değilse sessizce düz metin).
if [ -t 1 ]; then
  G='\033[1;32m'; Y='\033[1;33m'; R='\033[1;31m'; D='\033[2m'; N='\033[0m'
else
  G=''; Y=''; R=''; D=''; N=''
fi
info() { printf "${Y}▶${N} %s\n" "$1"; }
ok()   { printf "${G}✓${N} %s\n" "$1"; }
die()  { printf "${R}✗ %s${N}\n" "$1" >&2; exit 1; }

build_web() {
  info "Frontend statik export derleniyor (frontend/out)…"
  command -v npm >/dev/null || die "npm bulunamadı"
  ( cd frontend && npm run build >/dev/null ) || die "frontend derlemesi başarısız"
  ok "Web arayüzü hazır: frontend/out"
}

build_bin() {
  info "Go binary derleniyor (bin/embra)…"
  command -v go >/dev/null || die "go bulunamadı"
  CGO_ENABLED=0 go build -o bin/embra ./cmd/embra/ || die "binary derlemesi başarısız"
  ok "Binary hazır: bin/embra"
}

target="${1:-all}"
start=$(date +%s)
case "$target" in
  web) build_web ;;
  bin) build_bin ;;
  all) build_web; build_bin ;;
  *)   die "bilinmeyen hedef: '$target' (web | bin | all)" ;;
esac

printf "${D}%s sn'de tamamlandı. eBPF için: sudo ./bin/embra ${N}\n" "$(( $(date +%s) - start ))"
