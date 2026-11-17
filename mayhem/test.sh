#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# 1) Upstream's libcheck unit suite (unittests/: queue, buffer, hmac, route, dedup, wire, zmqhub),
# built by build.sh into build/tests. libcheck prints "<pct>%: Checks: N, Failures: F, Errors: E";
# each check asserts values (ck_assert_*), e.g. HMAC known answers, header encode/decode round trips,
# zmqhub frames sent and received over inproc PAIR sockets. Every check counts as one test.
passed=0 failed=0
runner=build/tests/unittests/csp_tests
if [ ! -x "$runner" ]; then
  echo "test.sh: $runner missing — mayhem/build.sh did not build the suite" >&2
  emit_ctrf "libcheck" 0 1 0
  exit 1
fi
log=$(mktemp)
"$runner" 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
line=$(grep -E '^[0-9]+%: Checks: [0-9]+, Failures: [0-9]+, Errors: [0-9]+' "$log" | tail -1)
rm -f "$log"
if [ -z "$line" ]; then
  echo "test.sh: no libcheck summary in the runner output (exit $rc)" >&2
  emit_ctrf "libcheck" 0 1 0
  exit 1
fi
checks=$(sed -E 's/.*Checks: ([0-9]+).*/\1/' <<<"$line")
failures=$(sed -E 's/.*Failures: ([0-9]+).*/\1/' <<<"$line")
errors=$(sed -E 's/.*Errors: ([0-9]+).*/\1/' <<<"$line")
failed=$(( failures + errors ))
passed=$(( checks - failed ))
if [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; then failed=1; fi

# 2) The programs upstream's .github/workflows/build-test.yml runs after its build, one test per
# invocation, same arguments:
#  - csp_arch: assert()s on the POSIX clock, sleep and queue API (built with asserts on);
#  - csp_server_client -T 10: client and server over the loopback interface in one process, exits 1
#    if the server received fewer than 5 packets;
#  - csp_sfp_server_client --mtu M --size S: an SFP transfer over loopback, exits 1 on a size or
#    data mismatch;
#  - "UDP Server Test" and "ZMQ Client Test", CSP v1 and v2: csp_server and csp_client as two
#    processes over 127.0.0.1 (UDP) or a local zmqproxy (ZMQ); passes only if both exit 0 (the server
#    exits 1 if it received fewer than 5 packets, the client if fewer than 5 pings succeeded).
# Not run: the KISS tests (a socat pty pair; socat is not in the image) and the CAN tests (a vcan0
# device: the vcan kernel module and root). The "UDP Client Test" and "ZMQ Server Test" are the same
# exchange with the two processes started in the other order.
ex=build/tests/examples
run_case() {  # run_case <name> <cmd...>
  local name="$1"; shift
  if [ ! -x "$1" ]; then
    echo "test.sh: $1 missing — mayhem/build.sh did not build it" >&2
    failed=$(( failed + 1 )); return
  fi
  local out; out=$(mktemp)
  if "$@" >"$out" 2>&1; then
    echo "PASS $name"; passed=$(( passed + 1 ))
  else
    echo "FAIL $name (exit $?)"; tail -20 "$out"; failed=$(( failed + 1 ))
  fi
  rm -f "$out"
}
run_case csp_arch "$ex/csp_arch"
run_case "csp_server_client -T 10" "$ex/csp_server_client" -T 10
for ms in "1 1" "1 128" "128 1" "128 10" "128 100" "128 1000" "128 10000" "128 100000"; do
  set -- $ms
  run_case "csp_sfp_server_client --mtu $1 --size $2" "$ex/csp_sfp_server_client" --mtu "$1" --size "$2"
done

# run_pair <name> <server cmd...> -- <client cmd...>: server in the background, client in the
# foreground; both must exit 0.
run_pair() {
  local name="$1"; shift
  local srv=() cli=()
  while [ "$1" != "--" ]; do srv+=("$1"); shift; done; shift
  cli=("$@")
  local out; out=$(mktemp)
  "${srv[@]}" >"$out.srv" 2>&1 & local spid=$!
  "${cli[@]}" >"$out" 2>&1; local crc=$?
  wait "$spid"; local src=$?
  if [ "$crc" -eq 0 ] && [ "$src" -eq 0 ]; then
    echo "PASS $name"; passed=$(( passed + 1 ))
  else
    echo "FAIL $name (server exit $src, client exit $crc)"; tail -5 "$out.srv" "$out"
    failed=$(( failed + 1 ))
  fi
  rm -f "$out" "$out.srv"
}
for v in 1 2; do
  run_pair "udp server/client -v $v" \
    "$ex/csp_server" -u 127.0.0.1 -a 1 -T 10 -v "$v" -- \
    "$ex/csp_client" -u 127.0.0.1 -a 2 -C 1 -T 10 -v "$v"
  "$ex/zmqproxy" >/dev/null 2>&1 & proxy=$!
  run_pair "zmq server/client -v $v" \
    "$ex/csp_server" -z localhost -a 1 -T 10 -v "$v" -- \
    "$ex/csp_client" -z localhost -a 2 -C 1 -t -v "$v"
  kill "$proxy" 2>/dev/null; wait "$proxy" 2>/dev/null
done

emit_ctrf "libcheck+examples" "$passed" "$failed" 0
