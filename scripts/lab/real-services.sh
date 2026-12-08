#!/usr/bin/env bash
# Start the distribution's own DNS, LDAP/LDAPS, SMB/NetBIOS and RPC daemons on this machine with
# fictional data, for end-to-end checks against real implementations.
#
# Needs root and changes which daemons run: use it only in a disposable container or VM.
# Usage: ZEROSCOPE_LAB_DISPOSABLE=1 bash scripts/lab/real-services.sh start|stop DIRECTORY
# Packages (Kali/Debian): dnsmasq-base slapd samba rpcbind openssl
set -u

ACTION=${1:-}
DIR=${2:-}
# Loopback by default. NetBIOS needs the system's own non-loopback address: nmbd serves no other.
ADDRESS=${ZEROSCOPE_LAB_ADDRESS:-127.0.0.1}
if [ "${ZEROSCOPE_LAB_DISPOSABLE:-0}" != 1 ] || [ "$(id -u)" != 0 ] || [ -z "$DIR" ]; then
    echo "Refusing: needs root, a directory and ZEROSCOPE_LAB_DISPOSABLE=1 (disposable system)." >&2
    exit 2
fi

# Only the processes recorded in DIRECTORY, or started with a file from it, are stopped.
stop_all() {
    local pids file pid
    pids=$(pgrep -f -- "$DIR/(slapd|smb)\.conf|--pid-file=$DIR/")
    for file in "$DIR"/*.pid "$DIR"/samba/*.pid; do
        [ -s "$file" ] && pids="$pids $(cat "$file")"
    done
    for pid in $pids; do
        kill "$pid" 2>/dev/null
    done
    sleep 2
    for pid in $pids; do
        kill -KILL "$pid" 2>/dev/null
    done
}

if [ "$ACTION" = stop ]; then
    stop_all
    exit 0
fi
[ "$ACTION" = start ] || { echo "start or stop" >&2; exit 2; }
for tool in dnsmasq slapd smbd nmbd rpcbind openssl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Missing: $tool" >&2; exit 2; }
done
mkdir -p "$DIR/ldap" "$DIR/samba" /run/samba  # Samba expects its own run directory to exist
chmod 755 "$DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=dc1.lab.test \
    -addext "subjectAltName=DNS:dc1.lab.test,DNS:lab.test" \
    -keyout "$DIR/key.pem" -out "$DIR/cert.pem" 2>/dev/null || exit 2

# These SRV records are fictional DNS data, not a claim that the lab runs an AD controller.
dnsmasq --conf-file=/dev/null --listen-address="$ADDRESS" --bind-interfaces --no-resolv \
    --no-hosts --user=root --pid-file="$DIR/dnsmasq.pid" \
    --auth-server=ns.lab.test,"$ADDRESS" --auth-zone=lab.test \
    --host-record=dc1.lab.test,"$ADDRESS" --host-record=dc2.lab.test,"$ADDRESS" \
    --host-record=gc.lab.test,"$ADDRESS" --host-record=ns.lab.test,"$ADDRESS" \
    --srv-host=_ldap._tcp.dc._msdcs.lab.test,dc1.lab.test,389,0,100 \
    --srv-host=_kerberos._tcp.dc._msdcs.lab.test,dc2.lab.test,88,10,50 \
    --srv-host=_ldap._tcp.gc._msdcs.lab.test,gc.lab.test,3268,5,25 || exit 2

cat >"$DIR/slapd.conf" <<EOF
include /etc/ldap/schema/core.schema
pidfile $DIR/slapd.pid
modulepath /usr/lib/ldap
moduleload back_mdb
TLSCertificateFile $DIR/cert.pem
TLSCertificateKeyFile $DIR/key.pem
database mdb
suffix "dc=lab,dc=test"
directory $DIR/ldap
EOF
slapd -f "$DIR/slapd.conf" -h "ldap://$ADDRESS:389/ ldaps://$ADDRESS:636/" || exit 2

cat >"$DIR/smb.conf" <<EOF
[global]
workgroup = LABGROUP
netbios name = FILESRV
server role = standalone server
interfaces = lo $ADDRESS
bind interfaces only = yes
private dir = $DIR/samba
lock directory = $DIR/samba
state directory = $DIR/samba
cache directory = $DIR/samba
pid directory = $DIR/samba
ncalrpc dir = $DIR/samba/ncalrpc
log file = $DIR/samba/log.%m
load printers = no
disable spoolss = yes
EOF
smbd -D -s "$DIR/smb.conf" || exit 2
nmbd -D -s "$DIR/smb.conf" || exit 2
rpcbind -h "$ADDRESS" || exit 2
pgrep -o rpcbind >"$DIR/rpcbind.pid"
sleep 3
echo "READY dns 53 rpcbind 111 netbios 137 smb 139/445 ldap 389 ldaps 636"
