#!/usr/bin/env bash
# ZeroScope's UDP scan against REAL Nmap, on this machine's loopback only (127.0.0.1).
#
# It starts two fictional UDP services on 127.0.0.1 (scripts/lab/udp_services.py) and checks, with
# real sudo and real processes: the arguments and Nmap build that were used, the sudo request and
# its credentials, unprivileged TCP, cancellation, both kinds of time limit, orphan processes, the
# XML import, evidence hashes and the final report. Nothing is ever sent to another address.
#
# Run it from a terminal, as an ORDINARY user, on Kali with a reviewed Nmap build (zeroscope
# doctor says which). sudo asks for your password when ZeroScope starts its UDP stage, unless the
# credentials are already valid (sudo -v) or Nmap has file capabilities (setcap).
#
# Usage: bash scripts/lab/udp_loopback.sh [NEW_OUTPUT_DIRECTORY]
# ZEROSCOPE_LAB_PROFILE=tcp-full runs the default TCP profile (several minutes); default tcp-common.
set -u

REPO=$(cd -- "$(dirname -- "$0")/../.." && pwd)
LAB=${1:-"$HOME/zeroscope-lab/udp-$(date +%Y%m%d-%H%M%S)"}
PROFILE=${ZEROSCOPE_LAB_PROFILE:-tcp-common}
TARGET=127.0.0.1
failures=0
server=""

for tool in zeroscope python3 nmap pgrep sudo; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Missing required tool: $tool" >&2; exit 2; }
done
if [ ! -t 0 ] || [ ! -t 2 ]; then
    echo "Run this from a terminal: sudo must be able to ask for the password." >&2
    exit 2
fi
if [ "$(id -u)" = 0 ] && [ "${ZEROSCOPE_LAB_ALLOW_ROOT:-0}" != 1 ]; then
    echo "Run it as an ordinary user to exercise sudo (ZEROSCOPE_LAB_ALLOW_ROOT=1 to test root)." >&2
    exit 2
fi

mkdir -p -- "$(dirname -- "$LAB")" && mkdir -- "$LAB" || exit 2
LAB=$(cd -- "$LAB" && pwd)
export ZEROSCOPE_HOME="$LAB/home"
WS="$ZEROSCOPE_HOME/ip-$TARGET"

find_python() {
    local launcher
    launcher=$(command -v zeroscope) || return 1
    PYTHON=("$(sed -n '1s/^#!//p' "$launcher")")
    if [ "${PYTHON[0]:-}" = /bin/sh ]; then
        PYTHON=("$(sed -n "2s/^'''exec' [\"']\{0,1\}\([^\"' ]*\).*/\1/p" "$launcher")")
    fi
    "${PYTHON[@]}" -c 'import zeroscope' 2>/dev/null && return 0
    PYTHON=("$(dirname -- "$launcher")/python")
    "${PYTHON[@]}" -c 'import zeroscope' 2>/dev/null && return 0
    PYTHON=(python3)
    "${PYTHON[@]}" -c 'import zeroscope' 2>/dev/null && return 0
    echo "Cannot find the Python that ZeroScope is installed in." >&2
    return 1
}
find_python || exit 2

# Only the service that this script started is ever signalled.
stop() {
    local pid=$1
    [ -n "$pid" ] || return 0
    kill "$pid" 2>/dev/null
    for _ in $(seq 50); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
    done
}
trap 'stop "$server"' EXIT

step() {
    printf '\n=== %s ===\n$' "$1"
    shift
    printf ' %q' "$@"
    printf '\n'
    if "$@"; then
        echo "--- OK"
    else
        echo "--- FAILED (exit $?)"
        failures=$((failures + 1))
    fi
}

# expect CODE TEXT COMMAND...: the command must end with CODE and say TEXT.
expect() {
    local wanted=$1 text=$2 output code
    shift 2
    output=$("$@" 2>&1)
    code=$?
    printf '%s\n' "$output"
    [ "$code" -eq "$wanted" ] || { echo "expected exit $wanted, got $code"; return 1; }
    printf '%s' "$output" | tr -s ' \n' ' ' | grep -qF -- "$text" ||
        { echo "expected output: $text"; return 1; }
}

# Nmap (or the sudo that started it) with a data directory of this lab: none may remain a few
# seconds after a run, whichever workspace of the lab it belonged to.
leftovers() { pgrep -f -- "--datadir $LAB/" 2>/dev/null; }
no_nmap_left() {
    local pids
    for _ in $(seq 40); do
        pids=$(leftovers) || return 0
        sleep 0.5
    done
    echo "Nmap processes still running for this workspace: $pids"
    return 1
}

# in_group SECONDS SIGNAL CODE TEXT COMMAND...: run in its own process group, signal that whole
# group after SECONDS (what Ctrl+C does), and require exit CODE and TEXT in the output.
in_group() {
    local after=$1 signal=$2 wanted=$3 text=$4 log code
    shift 4
    log=$(mktemp "$LAB/group.XXXXXX")
    set -m
    "$@" >"$log" 2>&1 &
    local job=$!
    set +m
    sleep "$after"
    kill "-$signal" -- "-$job" 2>/dev/null
    wait "$job"
    code=$?
    cat "$log"
    [ "$code" -eq "$wanted" ] || { echo "expected exit $wanted, got $code"; return 1; }
    tr -s ' \n' ' ' <"$log" | grep -qF -- "$text" || { echo "expected output: $text"; return 1; }
}

# limits MIN MAX MARGIN ARGUMENTS...: ZeroScope's UDP time limits, shortened for this one run.
limits() {
    local shortest=$1 longest=$2 margin=$3
    shift 3
    "${PYTHON[@]}" - "$shortest" "$longest" "$margin" "$@" <<'PY'
import sys
from typer.testing import CliRunner
from zeroscope.cli.main import app
from zeroscope.execution import nmap

nmap.UDP_SHORTEST_TIMEOUT, nmap.UDP_LONGEST_TIMEOUT, nmap.HOST_TIMEOUT_MARGIN = map(int, sys.argv[1:4])
result = CliRunner().invoke(app, sys.argv[4:])
print(result.output)
raise SystemExit(result.exit_code)
PY
}

# no_elevation WORKSPACE: Nmap ran there, and never through sudo or with raw-socket privileges.
no_elevation() {
    "${PYTHON[@]}" - "$1" <<'PY'
import sys
from pathlib import Path

from zeroscope.reporting.audit import read_events

runs = [e for e in read_events(Path(sys.argv[1])) if e.get("tool") == "nmap" and e.get("arguments")]
elevated = [e for e in runs if e.get("elevation")]
print(f"{len(runs)} Nmap runs recorded, {len(elevated)} elevated")
raise SystemExit(0 if runs and not elevated else 1)
PY
}

python3 -u "$REPO/scripts/lab/udp_services.py" >"$LAB/udp-services.log" 2>&1 &
server=$!
for _ in $(seq 50); do
    grep -q '^READY' "$LAB/udp-services.log" && break
    kill -0 "$server" 2>/dev/null || break
    sleep 0.2
done
grep -q '^READY' "$LAB/udp-services.log" || {
    cat "$LAB/udp-services.log" >&2
    echo "The UDP lab services did not start; are 127.0.0.1 UDP ports 1434 and 5060 free?" >&2
    exit 2
}

cd -- "$LAB" || exit 2

step "Nmap is a reviewed build with the data files that were reviewed" \
    expect 0 "Nmap files: reviewed" zeroscope doctor
step "Version" nmap --version
step "Dry run: exact commands, nothing sent" \
    expect 0 "Planned command (UDP, first):" zeroscope scan "$TARGET" --dry-run -v --profile "$PROFILE"
step "Dry run created nothing" test ! -e "$ZEROSCOPE_HOME"

step "scan: UDP and TCP, real sudo, real Nmap, loopback only" \
    zeroscope scan "$TARGET" --profile "$PROFILE" --no-wordlist
if [ ! -d "$WS" ]; then
    echo "No workspace was created: the scan could not start." >&2
    exit 1
fi
step "Arguments, privileges, hashes and states (open: 1434 and 5060)" \
    "${PYTHON[@]}" "$REPO/scripts/lab/udp_check.py" "$WS" 1434 5060
step "No Nmap left running after the scan" no_nmap_left
step "The final report separates TCP and UDP and calls the answered ports open" \
    sh -c 'f=$(ls "$0"/reports/run-*.md | grep -v evidence | head -n 1); grep -q "| 1434 | udp | abierto" "$f" && grep -q "| 5060 | udp | abierto" "$f" && grep -q "| udp |" "$f"' "$WS"
step "Audit trail and evidence reconcile" expect 0 "0 issues" zeroscope audit -w "$WS"
step "Private audit package" \
    zeroscope audit export --private --output "$LAB/audit-private.zip" -w "$WS"
step "Audit package integrity" \
    python3 "$REPO/scripts/lab/verify_audit.py" "$LAB/audit-private.zip" nmap

# Identification of the services is Nmap's own judgement of the fictional answers: reported, not
# required, because a match line may differ between Nmap builds.
echo
echo "--- Services Nmap named on the UDP ports (informational):"
zeroscope inventory -w "$WS" 2>&1 | grep -E '^ *(1434|5060)/udp' || echo "(none listed)"

# --no-sudo changes nothing for root or for an Nmap that has file capabilities: those still scan.
step "Without privileges the UDP stage is skipped, says why, and starts no Nmap" \
    sh -c 'zeroscope udp "$0" --no-sudo -w "$1" >"$2" 2>&1; code=$?; cat "$2"; \
           if [ "$(id -u)" = 0 ] || \
              getcap "$(readlink -f "$(command -v nmap)")" 2>/dev/null | grep -q cap_net_raw; then \
               [ "$code" -eq 0 ]; \
           else \
               [ "$code" -eq 1 ] && grep -q "No raw-socket privileges" "$2"; \
           fi' "$TARGET" "$WS" "$LAB/no-sudo.log"
step "No Nmap left running after --no-sudo" no_nmap_left

# A job in its own process group cannot ask for a password on the terminal, so sudo's credentials
# are made here, by you, for the runs below. ZeroScope leaves credentials it did not make alone.
step "sudo credentials for the runs in the background (type your password here, once)" sudo -v
step "Ctrl+C: Nmap is stopped, evidence kept, nothing is left running" \
    in_group 15 INT 130 "Interrupted" \
    zeroscope udp "$TARGET" --ports all --no-service-detection -w "$LAB/interrupted"
step "No Nmap left running after Ctrl+C" no_nmap_left

step "ZeroScope's own time limit stops Nmap (limit 25 s, Nmap's own limit far later)" \
    expect 1 "timed out after 25s" \
    limits 25 25 -300 udp "$TARGET" --ports all --no-service-detection -w "$LAB/timeout"
step "No Nmap left running after ZeroScope's time limit" no_nmap_left

step "Nmap's own --host-timeout is recognised, and nothing is imported from it" \
    expect 1 "stopped the scan itself" \
    limits 75 75 60 udp "$TARGET" --ports all --no-service-detection -w "$LAB/hosttimeout"
step "No Nmap left running after --host-timeout" no_nmap_left

step "--no-udp: the plan says so and UDP is not scanned" \
    expect 0 "No Nmap UDP scan (--no-udp)" \
    zeroscope scan "$TARGET" --profile tcp-basic --no-udp -w "$LAB/no-udp"
step "...and no Nmap run of that workspace was elevated" no_elevation "$LAB/no-udp"

stop "$server"
server=""
printf '\nResults (private, review before sharing): %s\n' "$LAB"
if [ "$failures" -ne 0 ]; then
    echo "UDP loopback validation: $failures step(s) FAILED."
    exit 1
fi
echo "UDP loopback validation: all steps OK."
