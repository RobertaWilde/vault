#!/usr/bin/env bash
# Acceptance gate for Vault database credential rotation <-> connection pool
# coordination.
#
# Runs:
#   1. The new poolrotation package tests, including the three-rotation gate
#      with a real database/sql driver and tracked physical connections.
#   2. The race detector on the coordinator package.
#   3. A real builtin/logical/database static-role rotate-role integration test.
#   4. vet and build checks for the changed packages.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

if [ -x /home/dev/go1.27.4/go/bin/go ]; then
  export GOROOT=/home/dev/go1.27.4/go
  export PATH="$GOROOT/bin:$PATH"
elif [ -x /home/dev/tools/go1.27.1/bin/go ]; then
  export GOROOT=/home/dev/tools/go1.27.1
  export PATH="$GOROOT/bin:$PATH"
fi

export GOTOOLCHAIN=local
export GOPATH="${GOPATH:-/home/dev/gopath}"
export GOCACHE="${GOCACHE:-$ROOT/.tmp/go-cache}"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"
export GOSUMDB=off
export CGO_ENABLED=1
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy 2>/dev/null || true

mkdir -p "$GOCACHE" artifacts
LOG="$ROOT/artifacts/vault-pool-rotation-acceptance.log"
: > "$LOG"

PASS=0
FAIL=0

run_step() {
  local name="$1"
  shift
  echo "================================================================" | tee -a "$LOG"
  echo "STEP: $name" | tee -a "$LOG"
  echo "CMD : $*" | tee -a "$LOG"
  echo "================================================================" | tee -a "$LOG"
  if "$@" >>"$LOG" 2>&1; then
    echo "[PASS] $name" | tee -a "$LOG"
    PASS=$((PASS + 1))
  else
    echo "[FAIL] $name (see $LOG)" | tee -a "$LOG"
    FAIL=$((FAIL + 1))
  fi
}

echo "Go: $(go version 2>&1)" | tee -a "$LOG"
echo "Root: $ROOT" | tee -a "$LOG"

run_step "poolrotation: three rotations, reclaim and alert gates" \
  go test ./helper/database/poolrotation/... -count=1 -v

run_step "poolrotation: race detector" \
  go test -race ./helper/database/poolrotation/... -count=1

run_step "database engine: rotations drive coordinator and event metadata" \
  go test ./builtin/logical/database -run 'TestAcceptance_DatabaseEngineThreeRotationsDrivesPoolCoordinator|TestAcceptance_DatabaseRotateEventContainsGenerationMetadata' -count=1 -v

run_step "vet poolrotation" \
  go vet ./helper/database/poolrotation/...

run_step "build changed packages" \
  go build ./helper/database/poolrotation/... ./builtin/logical/database/

echo "================================================================" | tee -a "$LOG"
echo "ACCEPTANCE SUMMARY: $PASS step(s) passed, $FAIL step(s) failed" | tee -a "$LOG"
grep -E 'TestAcceptance_ThreeRotations|TestAcceptance_Reclaim|TestAcceptance_Persistent|TestAcceptance_DatabaseEngine|--- PASS: TestAcceptance|FAIL|ACCEPTANCE' "$LOG" | tail -80 || true

if [ "$FAIL" -ne 0 ]; then
  echo "ACCEPTANCE RESULT: FAIL" | tee -a "$LOG"
  exit 1
fi

echo "ACCEPTANCE RESULT: PASS" | tee -a "$LOG"
exit 0
