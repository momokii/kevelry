#!/usr/bin/env bash
# T-0001 repeatable test command.
#
# Why this script exists: node, npm and npx on this host are snaps
# (/snap/bin/*). The ticket test runner executes commands in a context where
# snap-confine refuses to start:
#
#   snap-confine has elevated permissions and is not confined but should be.
#   Refusing to continue to avoid permission escalation attacks
#
# so `npx vitest` (and `npm test`) exit 1 before any test runs, and the snap's
# own payload path (/snap/node/current/bin/node) is not mounted in that
# namespace either. A non-snap Node is therefore vendored at
# .tooling/node22/bin/node: the official Node 22.23.5 linux-x64 build from
# nodejs.org, checksum-verified against SHASUMS256.txt, module ABI 127 (the ABI
# the installed native better-sqlite3 was built for). The runtime directory is
# gitignored; re-provision it with:
#
#   curl -fsSLO https://nodejs.org/dist/v22.23.5/node-v22.23.5-linux-x64.tar.xz
#   echo "cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8  node-v22.23.5-linux-x64.tar.xz" | sha256sum -c -
#   mkdir -p .tooling/node22 && tar -xJf node-v22.23.5-linux-x64.tar.xz \
#     -C .tooling/node22 --strip-components=1
#
# Scope: the three suites that cover the T-0001 changes — the KEV feed fallback,
# failed-attempt ledger and feed naming, the worker wiring that logs a mirrored
# day, and the edge-proxy trust boundary. All are offline, deterministic, and
# independent of the running container.
set -euo pipefail

cd "$(dirname "$0")/.."

NODE=".tooling/node22/bin/node"
if [ ! -x "$NODE" ]; then
  # Last resort on a host without the vendored runtime. Never accept a snap
  # launcher: it is the failure this script exists to avoid.
  CANDIDATE="$(command -v node || true)"
  case "$CANDIDATE" in
    /snap/* | "") CANDIDATE="" ;;
  esac
  if [ -z "$CANDIDATE" ] || [ ! -x "$CANDIDATE" ]; then
    echo "test-ticket: no non-snap node found; provision .tooling/node22 (see header)" >&2
    exit 127
  fi
  NODE="$CANDIDATE"
fi

exec "$NODE" ./node_modules/vitest/vitest.mjs run \
  tests/kev-import.test.ts \
  tests/worker.test.ts \
  tests/proxy-trust-boundary.test.ts
