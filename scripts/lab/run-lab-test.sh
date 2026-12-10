#!/usr/bin/env bash
# End-to-end ZeroScope check against fictional services bound to 127.0.0.1 only.
# Each command is its own authorization and asks no questions; read the printed plans.
# The default scan examines all 65,535 ports at no more than 500 probes per second, so the
# script takes several minutes. measure.py compares each run with the known inventory.
# DNS, LDAP, SMB, NetBIOS and RPC against real daemons: real-services.sh (disposable system).
#
# Usage: bash scripts/lab/run-lab-test.sh [NEW_OUTPUT_DIRECTORY]
# Set ZEROSCOPE_LAB_DIRB=1 to also run Kali's real /usr/share/wordlists/dirb/common.txt against
# the fictional HTTP service; without it that list is only validated with --dry-run.
set -u

REPO=$(cd -- "$(dirname -- "$0")/../.." && pwd)
LAB=${1:-"$HOME/zeroscope-lab/$(date +%Y%m%d-%H%M%S)"}
WORDS="$REPO/scripts/lab/words.txt"
WORDS_EDGE="$REPO/scripts/lab/words-edge.txt"
TARGET=127.0.0.1
failures=0
server=""
stress=""

for tool in zeroscope python3 openssl nmap curl gobuster; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Missing required tool: $tool" >&2; exit 2; }
done

mkdir -p -- "$(dirname -- "$LAB")" && mkdir -- "$LAB" || exit 2
LAB=$(cd -- "$LAB" && pwd)
export ZEROSCOPE_HOME="$LAB/home"
WS="$ZEROSCOPE_HOME/ip-$TARGET"

# stop PID: end one lab server that this script started, and wait until it is gone. No other
# process is ever signalled.
stop() {
    local pid=$1
    [ -n "$pid" ] || return 0
    kill "$pid" 2>/dev/null
    for _ in $(seq 50); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
    done
    kill -KILL "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    return 0
}

cleanup() {
    stop "$server"
    stop "$stress"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# The interpreter ZeroScope is installed in (virtualenv or pipx), as a command with its arguments:
# pipx writes "#!/path/to/python -E", which is two words and not one file name.
find_python() {
    local launcher first
    launcher=$(readlink -f -- "$(command -v zeroscope)")
    first=$(head -n 1 -- "$launcher")
    read -r -a PYTHON <<<"${first#\#!}"
    # For very long paths the launcher is a shell script that names Python on its second line.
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

# start LOG [ARGUMENTS]: run the fictional services and wait until they listen.
start() {
    local log=$1
    shift
    python3 -u "$REPO/scripts/lab/services.py" "$@" >"$log" 2>&1 &
    started=$!
    for _ in $(seq 50); do
        grep -q '^READY' "$log" && break
        kill -0 "$started" 2>/dev/null || break
        sleep 0.2
    done
    if ! grep '^READY' "$log"; then
        cat "$log" >&2
        echo "Lab services did not start; check that their ports are free." >&2
        exit 2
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

found_ports() {
    local listing port
    listing=$(COLUMNS=120 zeroscope inventory -w "$WS") || return 1
    for port in "$@"; do
        printf '%s\n' "$listing" | grep -qE "^ *$port/tcp +open" ||
            { echo "tcp/$port is not listed as open"; return 1; }
    done
}

start "$LAB/services.log"
server=$started

# Everything below runs outside the repository.
cd -- "$LAB" || exit 2

step "Version" zeroscope --version
step "Dependencies" zeroscope doctor
step "Dry run: no tools, no traffic" zeroscope scan "$TARGET" --dry-run --wordlist "$WORDS"
step "Dry run created nothing" test ! -e "$ZEROSCOPE_HOME"
step "Default scan: all ports, version detection, follow-ups and Gobuster" \
    zeroscope scan "$TARGET" --wordlist "$WORDS"
if [ ! -d "$WS" ]; then
    echo "No workspace was created: the scan could not start." >&2
    exit 1
fi
step "Services on usual and unusual ports were found" \
    found_ports 2121 2222 3000 8080 8443 61234
step "Web enumeration with Gobuster GET" \
    zeroscope web "$TARGET" --url "http://$TARGET:8080" --wordlist "$WORDS" \
    --gobuster-method GET -w "$WS"
step "Base path /app/ with origin-absolute and rejected entries" \
    zeroscope web "$TARGET" --url "http://$TARGET:8080/app/" --wordlist "$WORDS_EDGE" \
    --gobuster-method GET -w "$WS"
DIRB=/usr/share/wordlists/dirb/common.txt
if [ -r "$DIRB" ]; then
    step "Kali dirb common.txt is accepted (dry run)" \
        zeroscope web "$TARGET" --url "http://$TARGET:8080" --wordlist "$DIRB" --dry-run -w "$WS"
    if [ "${ZEROSCOPE_LAB_DIRB:-0}" = 1 ]; then
        step "Kali dirb common.txt against the fictional service" \
            zeroscope web "$TARGET" --url "http://$TARGET:8080" --wordlist "$DIRB" \
            --gobuster-method GET --threads 20 -w "$WS"
    fi
fi
step "Passive greeting read" zeroscope banner "$TARGET" --port 2121 -w "$WS"
step "Target view" zeroscope target show "$TARGET" -w "$WS"
step "Observations" zeroscope findings -w "$WS"
step "Markdown report" zeroscope report export --output "$LAB/report.md" -w "$WS"
step "Private audit package" \
    zeroscope audit export --private --output "$LAB/audit-private.zip" -w "$WS"
step "Audit package integrity and expected tools" \
    python3 "$REPO/scripts/lab/verify_audit.py" "$LAB/audit-private.zip" \
    nmap curl gobuster python-ssl python-socket

stop "$server"
server=""
step "Measured against the known inventory" \
    "${PYTHON[@]}" "$REPO/scripts/lab/measure.py" "$WS" main --stats "$LAB/services.log"

start "$LAB/protocols.log" --protocols
server=$started
PROTOCOLS="$LAB/protocols"
step "Protocol services: mail upgrade, RDP, portal and awkward ones" \
    zeroscope scan "$TARGET" --wordlist "$WORDS" -w "$PROTOCOLS"
step "Stored pages show forms and unverified references" \
    expect 0 "referenced, unverified" zeroscope summary -w "$PROTOCOLS" --all
step "Cookie values are not shown" \
    sh -c '! zeroscope summary -w "$0" --all | grep -q fictional-secret-value' "$PROTOCOLS"
step "Referenced pages are checked only on request" \
    zeroscope web "$TARGET" --url "http://$TARGET:8081" --check-references -w "$PROTOCOLS"
step "The resource map states what was verified and what was left alone" \
    expect 0 "never requested" zeroscope map --target "$TARGET" -w "$PROTOCOLS"
step "Windows view claims nothing from ports" \
    expect 0 "do not establish" zeroscope windows -w "$PROTOCOLS"
step "A second run reports what changed" \
    expect 0 "SINCE THE PREVIOUS RUN" zeroscope scan "$TARGET" --skip web -w "$PROTOCOLS"
stop "$server"
server=""
step "Measured against the known inventory" \
    "${PYTHON[@]}" "$REPO/scripts/lab/measure.py" "$PROTOCOLS" protocols --stats "$LAB/protocols.log"

start "$LAB/stress.log" --stress
stress=$started
step "A slow server is waited for" \
    zeroscope web "$TARGET" --url "http://$TARGET:8010" --get -w "$WS"
seq -f 'word%g' 500 >"$LAB/many.txt"
step "A rate limiting server is not pushed" \
    expect 1 "429" zeroscope web "$TARGET" --url "http://$TARGET:8011" \
    --wordlist "$LAB/many.txt" -w "$WS"
step "A server that never answers ends in a timeout, not in a hang" \
    expect 1 "failed" zeroscope web "$TARGET" --url "http://$TARGET:8012" -w "$WS"
step "Ctrl+C during a full scan keeps the finished blocks and says what is missing" \
    expect 130 "Their state is unknown, not closed" \
    timeout --preserve-status --signal=INT 40 \
    zeroscope scan "$TARGET" --ports-only -w "$LAB/interrupted"
step "--ports-only rejects --resume before continuing" \
    expect 1 "--ports-only cannot be combined" \
    zeroscope scan "$TARGET" --ports-only --resume -w "$LAB/interrupted"

printf '\nResults (private, review before sharing): %s\n' "$LAB"
if [ "$failures" -ne 0 ]; then
    echo "Lab test: $failures step(s) FAILED."
    echo "Other services listening on $TARGET are also queried; check each Execution summary."
    exit 1
fi
echo "Lab test: all steps OK."
