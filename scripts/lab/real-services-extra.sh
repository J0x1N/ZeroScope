#!/usr/bin/env bash
# Start more of the distribution's own daemons with fictional data, for end-to-end checks against
# real implementations: mail and file services with TLS upgrades, RDP, SNMP, NFS and databases,
# or (separately) a Samba Active Directory domain controller, which is Active Directory
# compatible but is not Microsoft's.
#
# Needs root and reconfigures daemons: use it only in a disposable container or VM.
# Usage: ZEROSCOPE_LAB_DISPOSABLE=1 bash scripts/lab/real-services-extra.sh start|ad|stop DIRECTORY
# Packages (Kali/Debian): vsftpd postfix dovecot-imapd dovecot-pop3d xrdp snmpd rpcbind
#   nfs-ganesha nfs-ganesha-mem mariadb-server postgresql redis-server memcached samba-ad-dc
#   samba-ad-provision
set -u

ACTION=${1:-}
DIR=${2:-}
if [ "${ZEROSCOPE_LAB_DISPOSABLE:-0}" != 1 ] || [ "$(id -u)" != 0 ] || [ -z "$DIR" ]; then
    echo "Refusing: needs root, a directory and ZEROSCOPE_LAB_DISPOSABLE=1 (disposable system)." >&2
    exit 2
fi
ADDRESS=127.0.0.1

# Only the processes recorded in DIRECTORY, or started with a file from it, are stopped.
stop_all() {
    local pids file pid
    [ -e "$DIR/postfix.started" ] && postfix stop >/dev/null 2>&1
    [ -e "$DIR/pg/postmaster.pid" ] &&
        su postgres -c "$(ls -d /usr/lib/postgresql/*/bin | tail -n 1)/pg_ctl -D $DIR/pg stop" \
            >/dev/null 2>&1
    pids=$(pgrep -f -- "$DIR/")
    for file in "$DIR"/*.pid "$DIR"/dovecot/master.pid "$DIR"/ad/pid/samba.pid; do
        [ -s "$file" ] && pids="$pids $(head -n 1 "$file")"
    done
    for pid in $pids; do
        [ "$pid" != $$ ] && kill "$pid" 2>/dev/null
    done
    sleep 3
    for pid in $pids; do
        [ "$pid" != $$ ] && kill -KILL "$pid" 2>/dev/null
    done
    rm -f "$DIR/postfix.started"
    [ -e "$DIR/xrdp.ini" ] && rm -f /run/xrdp/xrdp.pid  # xrdp refuses to start over its own leftover
}

if [ "$ACTION" = stop ]; then
    stop_all
    exit 0
fi

mkdir -p "$DIR" && chmod 755 "$DIR" || exit 2

if [ "$ACTION" = ad ]; then
    command -v samba-tool >/dev/null 2>&1 || { echo "Missing: samba-ad-dc" >&2; exit 2; }
    password="Lab-$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')-1a"
    # NT ACLs in a user attribute: containers lack the capability for the security namespace.
    samba-tool domain provision --realm=LAB.TEST --domain=LAB --server-role=dc \
        --dns-backend=SAMBA_INTERNAL --adminpass="$password" --host-name=dc1 \
        --host-ip="$ADDRESS" --targetdir="$DIR/ad" \
        --option="interfaces=lo" --option="bind interfaces only=yes" \
        --option="acl_xattr:security_acl_name=user.NTACL" \
        >"$DIR/provision.log" 2>&1 || { tail -n 20 "$DIR/provision.log" >&2; exit 2; }
    mkdir -p "$DIR/ad/pid"
    # -D leaves the controller half started in a container without an init system; -i does not.
    setsid samba -i -s "$DIR/ad/etc/smb.conf" --option="pid directory=$DIR/ad/pid" \
        --option="interfaces=lo" --option="bind interfaces only=yes" \
        </dev/null >"$DIR/samba.log" 2>&1 &
    for _ in $(seq 60); do
        ss -tlnH | grep -q ':88 ' && break
        sleep 1
    done
    ss -tlnH | grep -q ':88 ' || { tail -n 20 "$DIR/samba.log" >&2; exit 2; }
    echo "READY samba-ad dns 53 kerberos 88 rpc 135 ldap 389 smb 445 kpasswd 464 ldaps 636 gc 3268"
    exit 0
fi

[ "$ACTION" = start ] || { echo "start, ad or stop" >&2; exit 2; }
for tool in openssl vsftpd postfix dovecot xrdp snmpd rpcbind ganesha.nfsd mariadbd redis-server \
    memcached; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Missing: $tool" >&2; exit 2; }
done
# The daemons keep whatever output they are given, so they get a log and not the caller's pipe.
start_all() {
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=mail.lab.test \
    -addext "subjectAltName=DNS:mail.lab.test" \
    -keyout "$DIR/key.pem" -out "$DIR/cert.pem" 2>/dev/null || return 2

mkdir -p /var/run/vsftpd/empty
cat >"$DIR/vsftpd.conf" <<EOF
listen=YES
listen_address=$ADDRESS
background=YES
anonymous_enable=NO
local_enable=YES
ssl_enable=YES
rsa_cert_file=$DIR/cert.pem
rsa_private_key_file=$DIR/key.pem
seccomp_sandbox=NO
secure_chroot_dir=/var/run/vsftpd/empty
EOF
vsftpd "$DIR/vsftpd.conf" || return 2

postconf -e inet_interfaces=loopback-only inet_protocols=ipv4 myhostname=mail.lab.test \
    "smtpd_tls_cert_file=$DIR/cert.pem" "smtpd_tls_key_file=$DIR/key.pem" \
    smtpd_tls_security_level=may || return 2
postfix start >"$DIR/postfix.log" 2>&1 || { cat "$DIR/postfix.log" >&2; return 2; }
: >"$DIR/postfix.started"

mkdir -p "$DIR/dovecot"
cat >"$DIR/dovecot.conf" <<EOF
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
base_dir = $DIR/dovecot
protocols = imap pop3
listen = $ADDRESS
log_path = $DIR/dovecot.log
ssl = yes
ssl_server_cert_file = $DIR/cert.pem
ssl_server_key_file = $DIR/key.pem
mail_driver = maildir
mail_path = ~/Maildir
passdb static {
  password = $(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
}
userdb static {
  fields {
    uid = nobody
    gid = nogroup
    home = $DIR/dovecot/home
  }
}
EOF
dovecot -c "$DIR/dovecot.conf" || exit 2

mkdir -p /run/xrdp
sed -e "s|^port=.*|port=tcp://$ADDRESS:3389|" /etc/xrdp/xrdp.ini >"$DIR/xrdp.ini"
xrdp --config "$DIR/xrdp.ini" || exit 2

# No community and no user: the agent answers engine discovery and nothing else.
printf 'sysLocation fictional\n' >"$DIR/snmpd.conf"
snmpd -C -c "$DIR/snmpd.conf" -p "$DIR/snmpd.pid" -Lf "$DIR/snmpd.log" "udp:$ADDRESS:161" ||
    exit 2

if ! rpcinfo -p "$ADDRESS" >/dev/null 2>&1; then
    rpcbind -h "$ADDRESS" || return 2
    sleep 1
    pgrep -n -x -r R,S rpcbind >"$DIR/rpcbind.pid"
fi
cat >"$DIR/ganesha.conf" <<EOF
NFS_CORE_PARAM {
    Enable_NLM = false;
    Enable_RQUOTA = false;
    Bind_addr = $ADDRESS;
    MNT_Port = 20048;
    Protocols = 3;
    allow_set_io_flusher_fail = true;
}
EXPORT {
    Export_Id = 1; Path = /fictional/share; Pseudo = /fictional/share; Access_Type = RO;
    CLIENT { Clients = 127.0.0.1; Access_Type = RO; }
    FSAL { Name = MEM; }
}
EXPORT {
    Export_Id = 2; Path = /fictional/public; Pseudo = /fictional/public; Access_Type = RO;
    FSAL { Name = MEM; }
}
EOF
ganesha.nfsd -f "$DIR/ganesha.conf" -L "$DIR/ganesha.log" -p "$DIR/ganesha.pid" || exit 2

redis-server --bind "$ADDRESS" --port 6379 --daemonize yes --pidfile "$DIR/redis.pid" \
    --dir "$DIR" --save '' --logfile "$DIR/redis.log" || exit 2
memcached -d -l "$ADDRESS" -p 11211 -U 0 -u nobody -P "/tmp/zeroscope-lab-memcached.pid" || exit 2
sleep 1
cp /tmp/zeroscope-lab-memcached.pid "$DIR/memcached.pid" 2>/dev/null

mariadb-install-db --user=root --datadir="$DIR/mariadb" >"$DIR/mariadb-install.log" 2>&1 || exit 2
mariadbd --user=root --datadir="$DIR/mariadb" --bind-address="$ADDRESS" --port=3306 \
    --socket="$DIR/mysql.sock" --pid-file="$DIR/mariadb.pid" >"$DIR/mariadb.log" 2>&1 &

postgres_bin=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | tail -n 1)
if [ -n "$postgres_bin" ]; then
    mkdir -p "$DIR/pg" && chown postgres "$DIR/pg"
    su postgres -c "$postgres_bin/initdb -D $DIR/pg" >"$DIR/pg-install.log" 2>&1 || exit 2
    su postgres -c "$postgres_bin/pg_ctl -D $DIR/pg -l $DIR/pg/server.log \
        -o '-h $ADDRESS -k $DIR/pg' start" >>"$DIR/pg-install.log" 2>&1 || exit 2
fi
sleep 5
}

if ! start_all </dev/null >"$DIR/start.log" 2>&1; then
    tail -n 20 "$DIR/start.log" >&2
    exit 2
fi
echo "READY ftp 21 smtp 25 pop3 110/995 imap 143/993 rpcbind 111 snmp 161/udp nfs 2049" \
    "mysql 3306 rdp 3389 postgresql 5432 redis 6379 memcached 11211 mountd 20048"
