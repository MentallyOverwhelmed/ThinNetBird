#!/usr/bin/env bash
# Integration tests for ThinNetBird against a real self-hosted NetBird server.
#
# Runs the server locally in Docker with a test CA. The clients run in isolated
# network namespaces so they do not touch the host's routes, firewall,
# /etc/hosts or CA store. Requires root (network namespaces, TUN, nftables and
# Docker) and ports 443/tcp and 3478/udp free on the host.
#
# Usage: sudo scripts/test-docker-server.sh [test...]
#        scripts/test-docker-server.sh --list
#
# Tests (all run by default):
#   tunnel         peers connect and the default policy allows TCP both ways
#   port-range     management ACL TCP port range is allowed, other ports blocked
#   block-inbound  --block-inbound drops inbound traffic, outbound still works
#   relay          traffic uses the server relay when direct UDP is blocked
#
# Environment:
#   TNB_BIN        path to the x86_64 musl ThinNetBird binary
#   NETBIRD_IMAGE  server image (default netbirdio/netbird-server:0.86.1)
#   WAIT_SECONDS   timeout for each wait (default 60)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${TNB_BIN:-$ROOT/dist/x86_64-unknown-linux-musl/thinnetbird}"
IMAGE="${NETBIRD_IMAGE:-netbirdio/netbird-server:0.86.1}"
CONTAINER=tnb-test-server
WAIT_SECONDS="${WAIT_SECONDS:-60}"
HTTP_PORTS=(8080 18080 18081)
TESTS=(tunnel port-range block-inbound relay)

describe() {
    case "$1" in
        tunnel) echo "peers connect and the default policy allows TCP both ways" ;;
        port-range) echo "management ACL port range 18080-18081 allowed, 8080 blocked" ;;
        block-inbound) echo "--block-inbound drops inbound traffic, outbound still works" ;;
        relay) echo "traffic uses the server relay when direct UDP is blocked" ;;
    esac
}

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
fi
if [ "${1:-}" = "--list" ]; then
    for t in "${TESTS[@]}"; do printf '%-14s %s\n' "$t" "$(describe "$t")"; done
    exit 0
fi

SELECTED=()
if [ "$#" -eq 0 ]; then
    SELECTED=("${TESTS[@]}")
else
    for t in "$@"; do
        case " ${TESTS[*]} " in
            *" $t "*) SELECTED+=("$t") ;;
            *) echo "unknown test: $t (use --list)" >&2; exit 2 ;;
        esac
    done
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root (sudo $0)" >&2
    exit 1
fi
for cmd in docker openssl python3 ip nft unshare curl ss; do
    command -v "$cmd" >/dev/null || { echo "missing command: $cmd" >&2; exit 1; }
done
if [ ! -x "$BIN" ]; then
    echo "missing $BIN; run scripts/build-matrix.sh x86_64-unknown-linux-musl" >&2
    exit 1
fi
if ss -ltn "( sport = :443 )" 2>/dev/null | grep -q LISTEN; then
    echo "port 443/tcp is already in use on the host" >&2
    exit 1
fi

STATE="$(mktemp -d /tmp/thinnetbird-docker-test.XXXXXX)"
chmod 755 "$STATE"
mkdir -p "$STATE/certs" "$STATE/config" "$STATE/data" "$STATE/www" "$STATE/clients"
echo ok > "$STATE/www/index.html"
chmod -R 777 "$STATE/data"

cat > "$STATE/api.py" <<'PY'
import http.client, json, ssl, sys, time

ca, command = sys.argv[1], sys.argv[2]
ctx = ssl.create_default_context(cafile=ca)

def request(method, path, body=None, token=None):
    conn = http.client.HTTPSConnection("127.0.0.1", 443, context=ctx, timeout=10)
    headers = {"Host": "netbird.test"}
    if token:
        headers["Authorization"] = "Token " + token
    data = None
    if body is not None:
        data = json.dumps(body)
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=headers)
    resp = conn.getresponse()
    payload = resp.read().decode()
    conn.close()
    if resp.status >= 300:
        raise RuntimeError(f"{method} {path}: HTTP {resp.status}: {payload}")
    return json.loads(payload) if payload else None

if command == "wait":
    for _ in range(180):
        try:
            request("GET", "/api/instance")
            break
        except (OSError, RuntimeError):
            time.sleep(1)
    else:
        raise SystemExit("server did not become ready")
elif command == "setup":
    result = request("POST", "/api/setup", {
        "email": "admin@netbird.test",
        "password": "ThinNetBird-Test-Password-123!",
        "name": "Admin",
        "create_pat": True,
        "pat_expire_in": 1,
    })
    print(result["personal_access_token"])
elif command == "key":
    token = sys.argv[3]
    result = request("POST", "/api/setup-keys", {
        "name": "thinnetbird-test",
        "type": "reusable",
        "expires_in": 86400,
        "auto_groups": [],
        "usage_limit": 0,
    }, token)
    print(result["key"])
elif command == "policy":
    token, protocol = sys.argv[3], sys.argv[4]
    ranges = []
    if protocol in ("tcp", "udp"):
        ranges = [{"start": int(sys.argv[5]), "end": int(sys.argv[6])}]
    groups = request("GET", "/api/groups", token=token)
    policies = request("GET", "/api/policies", token=token)
    group = next(g for g in groups if g["name"] == "All")["id"]
    policy = policies[0]
    rule = policy["rules"][0]
    new_rule = {
        "id": rule.get("id"),
        "name": rule["name"],
        "enabled": True,
        "action": "accept",
        "bidirectional": True,
        "protocol": protocol,
        "sources": [group],
        "destinations": [group],
    }
    if ranges:
        new_rule["port_ranges"] = ranges
    request("PUT", "/api/policies/" + policy["id"], {
        "name": policy["name"],
        "description": policy.get("description", ""),
        "enabled": True,
        "rules": [new_rule],
    }, token)
else:
    raise SystemExit("unknown command " + command)
PY
api() { python3 "$STATE/api.py" "$STATE/certs/ca.crt" "$@"; }

cleanup() {
    set +e
    if declare -F stop_client >/dev/null; then
        for n in 1 2 3 4; do
            stop_client "$n"
        done
    fi
    for f in "$STATE"/clients/*.pid "$STATE"/http.pids; do
        [ -f "$f" ] || continue
        while read -r pid; do kill -TERM "$pid" 2>/dev/null; done < "$f"
    done
    sleep 0.5
    for f in "$STATE"/clients/*.pid "$STATE"/http.pids; do
        [ -f "$f" ] || continue
        while read -r pid; do kill -KILL "$pid" 2>/dev/null; done < "$f"
    done
    for n in 1 2 3 4; do
        ip netns del "tnbtest$n" 2>/dev/null
        ip link del "vtnb$n" 2>/dev/null
    done
    nft delete table inet tnb_test_direct 2>/dev/null
    docker rm -f "$CONTAINER" >/dev/null 2>&1
    rm -rf "$STATE"
}
trap cleanup EXIT

docker rm -f "$CONTAINER" >/dev/null 2>&1 || true

# Test CA and server certificate (netbird.test and 127.0.0.1).
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$STATE/certs/ca.key" -out "$STATE/certs/ca.crt" \
    -subj "/CN=ThinNetBird Test CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1
cat > "$STATE/certs/server.cnf" <<'EOF'
[req]
distinguished_name=dn
prompt=no
req_extensions=reqext
[dn]
CN=netbird.test
[reqext]
subjectAltName=DNS:netbird.test,DNS:localhost,IP:127.0.0.1,IP:10.0.2.2
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
[v3]
subjectAltName=DNS:netbird.test,DNS:localhost,IP:127.0.0.1,IP:10.0.2.2
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
openssl req -newkey rsa:2048 -nodes -keyout "$STATE/certs/server.key" \
    -out "$STATE/certs/server.csr" -config "$STATE/certs/server.cnf" >/dev/null 2>&1
openssl x509 -req -in "$STATE/certs/server.csr" -CA "$STATE/certs/ca.crt" \
    -CAkey "$STATE/certs/ca.key" -CAcreateserial -out "$STATE/certs/server.crt" -days 2 \
    -extfile "$STATE/certs/server.cnf" -extensions v3 >/dev/null 2>&1

cat > "$STATE/config/config.yaml" <<EOF
server:
  listenAddress: ":443"
  exposedAddress: "https://netbird.test"
  stunPorts: [3478]
  metricsPort: 9090
  healthcheckAddress: ":9000"
  logLevel: "info"
  logFile: "console"
  tls:
    certFile: "/certs/server.crt"
    keyFile: "/certs/server.key"
  authSecret: "$(openssl rand -base64 32 | tr -d '=\n')"
  dataDir: "/var/lib/netbird"
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  auth:
    issuer: "https://netbird.test/oauth2"
    signKeyRefreshEnabled: true
    sessionCookieEncryptionKey: "$(openssl rand -base64 32)"
    dashboardRedirectURIs:
      - "https://netbird.test/nb-auth"
      - "https://netbird.test/nb-silent-auth"
    cliRedirectURIs:
      - "http://localhost:53000/"
  store:
    engine: "sqlite"
    encryptionKey: "$(openssl rand -base64 32)"
EOF

docker run -d --name "$CONTAINER" \
    -p 443:443 -p 3478:3478/udp \
    -e NB_SETUP_PAT_ENABLED=true \
    -v "$STATE/config:/etc/netbird:ro" \
    -v "$STATE/certs:/certs:ro" \
    -v "$STATE/data:/var/lib/netbird" \
    "$IMAGE" >/dev/null

if ! api wait; then
    docker logs --tail=50 "$CONTAINER" >&2 || true
    exit 1
fi
PAT="$(api setup)"
KEY="$(api key "$PAT")"

# Client trust bundle and namespace files. The host trust store is copied so
# the clients can still resolve the public internet if needed.
cat /etc/ssl/certs/ca-certificates.crt "$STATE/certs/ca.crt" > "$STATE/clients/ca-bundle.crt"
printf 'nameserver 127.0.0.1\n' > "$STATE/clients/resolv.conf"

create_namespace() {
    local n="$1"
    ip netns add "tnbtest$n"
    ip link add "vtnb$n" type veth peer name "vtnbc$n"
    ip link set "vtnbc$n" netns "tnbtest$n"
    ip addr add "10.201.$n.1/24" dev "vtnb$n"
    ip link set "vtnb$n" up
    ip netns exec "tnbtest$n" ip link set lo up
    ip netns exec "tnbtest$n" ip addr add "10.201.$n.2/24" dev "vtnbc$n"
    ip netns exec "tnbtest$n" ip link set "vtnbc$n" up
    ip netns exec "tnbtest$n" ip route add default via "10.201.$n.1"
    printf '127.0.0.1 localhost\n10.201.%s.1 netbird.test\n' "$n" > "$STATE/clients/hosts$n"
}

for n in 1 2; do
    create_namespace "$n"
done

start_client() {
    local n="$1"
    shift
    local extra="$*"
    local dir="$STATE/clients/peer$n"
    local log="$STATE/clients/peer$n.log"
    mkdir -p "$dir"
    : > "$log"
    TNB_DURATION=600 HOME="$dir" \
        ip netns exec "tnbtest$n" unshare -m sh -c "
            mount --make-rprivate /
            mount --bind $STATE/clients/hosts$n /etc/hosts
            mount --bind $STATE/clients/resolv.conf /etc/resolv.conf
            mount --bind $STATE/clients/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt
            exec $BIN up --management-url netbird.test --setup-key '$KEY' \
                --hostname peer$n --config $dir/state.conf --disable-dns $extra
        " > "$log" 2>&1 &
    echo $! > "$STATE/clients/peer$n.pid"
}

stop_client() {
    local n="$1"
    local pidfile="$STATE/clients/peer$n.pid"
    [ -f "$pidfile" ] || return 0
    while read -r pid; do
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 50); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$pid" 2>/dev/null || true
    done < "$pidfile"
    rm -f "$pidfile"
}

start_clients() {
    for n in 1 2; do start_client "$n"; done
}

client_connected() {
    local n="$1"
    grep -q 'connected to' "$STATE/clients/peer$n.log" 2>/dev/null &&
        grep -q '^connected=true' "$STATE/clients/peer$n/state.conf" 2>/dev/null
}

wait_until() {
    local i
    for i in $(seq 1 "$WAIT_SECONDS"); do
        if "$@"; then return 0; fi
        sleep 1
    done
    return 1
}

peer_ip() {
    sed -n 's/^overlay_ip=//p' "$STATE/clients/peer$1/state.conf"
}

show_logs() {
    local peers=("$@")
    local n
    [ "${#peers[@]}" -gt 0 ] || peers=(1 2)
    for n in "${peers[@]}"; do
        echo "--- peer$n ---" >&2
        tail -n 60 "$STATE/clients/peer$n.log" >&2 || true
    done
}

fail() {
    echo "  FAIL: $*" >&2
}

start_http_servers() {
    local n="$1" ip port
    ip="$(peer_ip "$n")"
    for port in "${HTTP_PORTS[@]}"; do
        ip netns exec "tnbtest$n" python3 -m http.server "$port" --bind "$ip" \
            --directory "$STATE/www" > "$STATE/http-$n-$port.log" 2>&1 &
        echo $! >> "$STATE/http.pids"
    done
}

start_clients
if ! wait_until client_connected 1 || ! wait_until client_connected 2; then
    echo "clients did not connect" >&2
    show_logs
    exit 1
fi
IP1="$(peer_ip 1)"
IP2="$(peer_ip 2)"
start_http_servers 1
start_http_servers 2

reachable() {
    local n="$1" ip="$2" port="$3"
    ip netns exec "tnbtest$n" curl -fsS --max-time 2 -o /dev/null \
        "http://$ip:$port/" 2>/dev/null
}

range_rules() {
    ip netns exec "tnbtest$1" nft list table inet thinnetbird 2>/dev/null |
        grep -q '18080-18081'
}

block_inbound_rule() {
    ip netns exec "tnbtest$1" nft list chain inet thinnetbird forward 2>/dev/null |
        grep -q 'iifname "thinwg0" drop'
}

test_tunnel() {
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    if ! wait_until reachable 2 "$IP1" 8080; then
        fail "default policy did not allow peer2 -> peer1:8080"
        show_logs
        return 1
    fi
    if ! wait_until reachable 1 "$IP2" 8080; then
        fail "default policy did not allow peer1 -> peer2:8080"
        show_logs
        return 1
    fi
}

test_port_range() {
    api policy "$PAT" tcp 18080 18081 ||
        { fail "could not set the port-range policy"; return 1; }
    if ! wait_until range_rules 1 || ! wait_until range_rules 2; then
        fail "clients did not receive the 18080-18081 firewall rule"
        for n in 1 2; do
            echo "--- nft peer$n ---" >&2
            ip netns exec "tnbtest$n" nft list table inet thinnetbird >&2 || true
        done
        return 1
    fi
    if ! wait_until reachable 2 "$IP1" 18080; then
        fail "port 18080 in the allowed range is blocked"
        return 1
    fi
    if ! reachable 2 "$IP1" 18081 || ! reachable 1 "$IP2" 18080; then
        fail "port 18081 (or the reverse direction) is blocked"
        return 1
    fi
    if reachable 2 "$IP1" 8080 || reachable 1 "$IP2" 8080; then
        fail "port 8080 outside the allowed range is reachable"
        return 1
    fi
}

test_block_inbound() {
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    if ! wait_until reachable 2 "$IP1" 8080 || ! reachable 1 "$IP2" 8080; then
        fail "baseline tunnel is not working before the test"
        return 1
    fi
    stop_client 2
    start_client 2 --block-inbound
    if ! wait_until client_connected 2 || ! wait_until block_inbound_rule 2; then
        fail "peer2 did not come up with the block-inbound rule"
        show_logs 2
        return 1
    fi
    if ! wait_until reachable 2 "$IP1" 8080; then
        fail "outbound traffic from the peer with --block-inbound is blocked"
        return 1
    fi
    if reachable 1 "$IP2" 8080; then
        fail "inbound traffic to the peer with --block-inbound is still reachable"
        return 1
    fi
    stop_client 2
    start_client 2
    if ! wait_until client_connected 2 || ! wait_until reachable 1 "$IP2" 8080; then
        fail "peer2 did not recover after removing --block-inbound"
        show_logs 2
        return 1
    fi
}

block_direct_paths() {
    nft delete table inet tnb_test_direct 2>/dev/null || true
    nft add table inet tnb_test_direct
    nft 'add chain inet tnb_test_direct forward { type filter hook forward priority -300; policy accept; }'
    nft add rule inet tnb_test_direct forward iifname vtnb3 oifname vtnb4 drop
    nft add rule inet tnb_test_direct forward iifname vtnb4 oifname vtnb3 drop
}

unblock_direct_paths() {
    nft delete table inet tnb_test_direct 2>/dev/null || true
}

test_relay() {
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    # Fresh peers, so no previous direct connection is reused by the ICE agent.
    create_namespace 3
    create_namespace 4
    block_direct_paths
    start_client 3
    start_client 4
    if ! wait_until client_connected 3 || ! wait_until client_connected 4; then
        fail "clients did not connect with direct UDP blocked"
        show_logs 3 4
        unblock_direct_paths
        return 1
    fi
    IP3="$(peer_ip 3)"
    IP4="$(peer_ip 4)"
    start_http_servers 3
    start_http_servers 4
    if ! wait_until reachable 4 "$IP3" 8080 || ! reachable 3 "$IP4" 8080; then
        fail "HTTP through the relay did not work"
        show_logs 3 4
        unblock_direct_paths
        return 1
    fi
    if ! grep -q 'goes through the relay' "$STATE/clients/peer3.log" &&
       ! grep -q 'goes through the relay' "$STATE/clients/peer4.log"; then
        fail "traffic worked without a relay line in the client logs"
        show_logs 3 4
        unblock_direct_paths
        return 1
    fi
    stop_client 3
    stop_client 4
    unblock_direct_paths
}

failed=0
for t in "${SELECTED[@]}"; do
    echo "=== $t: $(describe "$t")"
    if "test_${t//-/_}"; then
        echo "ok: $t"
    else
        echo "FAIL: $t" >&2
        failed=$((failed + 1))
    fi
done

if [ "$failed" -ne 0 ]; then
    echo "$failed test(s) failed" >&2
    exit 1
fi
echo "all ${#SELECTED[@]} test(s) passed"
