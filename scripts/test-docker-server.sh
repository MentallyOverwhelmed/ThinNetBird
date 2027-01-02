#!/usr/bin/env bash
# Integration tests for ThinNetBird against a real self-hosted NetBird server.
#
# Runs the server locally in Docker with a test CA. The clients run in isolated
# network namespaces so they do not touch the host's routes, firewall,
# /etc/hosts or CA store. Requires root (network namespaces, TUN, nftables and
# Docker) and ports 443/tcp, ALT_PORT/tcp and 3478/udp free on the host.
#
# Usage: sudo scripts/test-docker-server.sh [test...]
#        scripts/test-docker-server.sh --list
#
# Tests (all run by default):
#   tunnel         peers connect and the default policy allows TCP both ways
#   port-range     management ACL TCP port range is allowed, other ports blocked
#   block-inbound  --block-inbound drops inbound traffic, outbound still works
#   relay          traffic uses the server relay when direct UDP is blocked
#   relay-return   a peer comes back to the relay after its handshake timed out
#   status         status without a running client does not register a peer
#   down           down stops the running client and removes its interface
#   management-port management URL with a non-default port
#   proxies        local port forward and SOCKS5 proxy reach a peer
#   setup-key      a deleted peer is not registered again by a saved setup key
#   official       interoperates with the official NetBird client
#   ipv6           peers connect directly over IPv6 with IPv4 forwarding blocked
#   wake           an official client that slept reaches its peer again
#   relay-only     an official client that stops using ICE is answered and reached
#
# Environment:
#   TNB_BIN        path to the x86_64 musl ThinNetBird binary
#   NETBIRD_IMAGE  server image (default netbirdio/netbird-server:0.86.1)
#   WAIT_SECONDS   timeout for each wait (default 60)
#   ALT_PORT       host port for the alternate management port (default 18443)
#   OFFICIAL_BIN   path to the official netbird binary (default downloads 0.86.1)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${TNB_BIN:-$ROOT/dist/x86_64-unknown-linux-musl/thinnetbird}"
IMAGE="${NETBIRD_IMAGE:-netbirdio/netbird-server:0.86.1}"
CONTAINER=tnb-test-server
WAIT_SECONDS="${WAIT_SECONDS:-60}"
ALT_PORT="${ALT_PORT:-18443}"
HTTP_PORTS=(8080 18080 18081)
IPV6_FORWARD_ORIG=""
TESTS=(tunnel port-range block-inbound relay relay-return status down
       management-port proxies setup-key official ipv6 wake relay-only)

describe() {
    case "$1" in
        tunnel) echo "peers connect and the default policy allows TCP both ways" ;;
        port-range) echo "management ACL port range 18080-18081 allowed, 8080 blocked" ;;
        block-inbound) echo "--block-inbound drops inbound traffic, outbound still works" ;;
        relay) echo "traffic uses the server relay when direct UDP is blocked" ;;
        relay-return) echo "a peer comes back to the relay after its handshake timed out" ;;
        status) echo "status without a running client does not register a peer" ;;
        down) echo "down stops the running client and removes its interface" ;;
        management-port) echo "management URL with a non-default port" ;;
        proxies) echo "local port forward and SOCKS5 proxy reach a peer" ;;
        setup-key) echo "a deleted peer is not registered again by a saved setup key" ;;
        official) echo "interoperates with the official NetBird client" ;;
        ipv6) echo "direct tunnel works over IPv6 with IPv4 forwarding blocked" ;;
        wake) echo "an official client that slept reaches its peer again" ;;
        relay-only) echo "an official client that stops using ICE is answered and reached" ;;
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
for cmd in docker openssl python3 ip nft unshare curl ss tar; do
    command -v "$cmd" >/dev/null || { echo "missing command: $cmd" >&2; exit 1; }
done
if [ ! -x "$BIN" ]; then
    echo "missing $BIN; run scripts/build-matrix.sh x86_64-unknown-linux-musl" >&2
    exit 1
fi
for port in 443 "$ALT_PORT"; do
    if ss -ltn "( sport = :$port )" 2>/dev/null | grep -q LISTEN; then
        echo "port $port/tcp is already in use on the host" >&2
        exit 1
    fi
done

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
elif command == "peers-count":
    token = sys.argv[3]
    print(len(request("GET", "/api/peers", token=token)))
elif command == "peer":
    token, name, field = sys.argv[3], sys.argv[4], sys.argv[5]
    for peer in request("GET", "/api/peers", token=token):
        if peer.get("name") == name:
            print(peer.get(field, ""))
            break
elif command == "del-peer":
    token, peer_id = sys.argv[3], sys.argv[4]
    request("DELETE", "/api/peers/" + peer_id, token=token)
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
        for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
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
    for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
        ip netns del "tnbtest$n" 2>/dev/null
        ip link del "vtnb$n" 2>/dev/null
    done
    nft delete table inet tnb_test_direct 2>/dev/null
    nft delete table inet tnb_test_v6_underlay 2>/dev/null
    if declare -F restore_ipv6_forwarding >/dev/null; then
        restore_ipv6_forwarding
    fi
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
  exposedAddress: "https://netbird.test:443"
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
    -p 443:443 -p "$ALT_PORT:443" -p 3478:3478/udp \
    -e NB_SETUP_PAT_ENABLED=true \
    -e NB_DISABLE_GEOLOCATION=true \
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

create_ipv6_namespace() {
    local n="$1"
    create_namespace "$n"
    ip -6 addr add "fd11:$n::1/64" nodad dev "vtnb$n"
    ip netns exec "tnbtest$n" ip -6 addr add "fd11:$n::2/64" nodad dev "vtnbc$n"
    ip netns exec "tnbtest$n" ip -6 route add default via "fd11:$n::1" dev "vtnbc$n"
}

start_client() {
    local n="$1"
    shift
    local extra="$*"
    local dir="$STATE/clients/peer$n"
    local log="$STATE/clients/peer$n.log"
    local mgmt="${TNB_TEST_MGMT_URL:-netbird.test}"
    mkdir -p "$dir"
    : > "$log"
    TNB_DURATION="${TNB_CLIENT_DURATION:-600}" HOME="$dir" \
        ip netns exec "tnbtest$n" unshare -m sh -c "
            mount --make-rprivate /
            mount --bind $STATE/clients/hosts$n /etc/hosts
            mount --bind $STATE/clients/resolv.conf /etc/resolv.conf
            mount --bind $STATE/clients/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt
            exec $BIN up --management-url $mgmt --setup-key '$KEY' \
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

# Drops the WireGuard handshakes that the clients pass to the kernel: 148 bytes
# and the UDP header, over the loopback interface.
hold_handshakes() {
    local n
    for n in "$@"; do
        ip netns exec "tnbtest$n" nft add table inet tnb_test_handshake
        ip netns exec "tnbtest$n" nft 'add chain inet tnb_test_handshake input { type filter hook input priority 0; }'
        ip netns exec "tnbtest$n" nft add rule inet tnb_test_handshake input iifname lo udp length 156 drop
    done
}

release_handshakes() {
    local n
    for n in "$@"; do
        ip netns exec "tnbtest$n" nft delete table inet tnb_test_handshake 2>/dev/null || true
    done
}

handshake_timed_out() {
    grep -q 'handshake is dead' "$STATE/clients/peer$1.log"
}

test_relay_return() {
    # The timeout alone takes half a minute.
    local ok=1 WAIT_SECONDS=$((WAIT_SECONDS * 2))
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    if ! ip netns exec tnbtest3 true 2>/dev/null; then
        create_namespace 3
        create_namespace 4
    fi
    block_direct_paths
    hold_handshakes 3 4
    start_client 3
    start_client 4
    if ! wait_until handshake_timed_out 3 || ! wait_until handshake_timed_out 4; then
        fail "no handshake timeout while the handshakes were held back"
        ok=0
    fi
    release_handshakes 3 4
    if [ "$ok" = 1 ]; then
        IP3="$(peer_ip 3)"
        start_http_servers 3
        if ! wait_until reachable 4 "$IP3" 8080; then
            fail "the peer did not come back to the relay after the handshake timeout"
            ok=0
        fi
    fi
    [ "$ok" = 1 ] || show_logs 3 4
    stop_client 3
    stop_client 4
    unblock_direct_paths
    [ "$ok" = 1 ]
}

peer_registered() {
    [ -n "$(api peer "$PAT" "peer$1" id 2>/dev/null)" ]
}

test_status() {
    local dir="$STATE/clients/status"
    local before after out rc
    mkdir -p "$dir"
    before="$(api peers-count "$PAT")"
    if out="$(
        ip netns exec tnbtest1 unshare -m sh -c "
            mount --make-rprivate /
            mount --bind $STATE/clients/hosts1 /etc/hosts
            mount --bind $STATE/clients/resolv.conf /etc/resolv.conf
            mount --bind $STATE/clients/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt
            exec $BIN status --management-url netbird.test --setup-key '$KEY' \
                --config $dir/state.conf
        " 2>&1
    )"; then
        rc=0
    else
        rc=$?
    fi
    after="$(api peers-count "$PAT")"
    if [ "$rc" -eq 0 ]; then
        fail "status succeeded without a running client"
        return 1
    fi
    if ! grep -q 'not connected' <<<"$out"; then
        fail "status error did not say the client is not connected"
        return 1
    fi
    if [ "$before" != "$after" ]; then
        fail "status registered a peer ($before -> $after)"
        return 1
    fi
}

test_down() {
    local n=5
    local dir="$STATE/clients/peer$n"
    local pid
    create_namespace "$n"
    start_client "$n"
    if ! wait_until client_connected "$n"; then
        fail "peer$n did not connect"
        show_logs "$n"
        return 1
    fi
    pid="$(cat "$STATE/clients/peer$n.pid")"
    if ! ip netns exec "tnbtest$n" "$BIN" down --config "$dir/state.conf"; then
        fail "down failed"
        show_logs "$n"
        return 1
    fi
    wait "$pid" 2>/dev/null || true
    if kill -0 "$pid" 2>/dev/null; then
        fail "down returned but the client is still running"
        show_logs "$n"
        return 1
    fi
    if ip netns exec "tnbtest$n" ip link show thinwg0 >/dev/null 2>&1; then
        fail "down left thinwg0 behind"
        return 1
    fi
    if [ -f "$dir/state.conf" ]; then
        fail "down left the state file behind"
        return 1
    fi
    if ! grep -q '^stopped' "$STATE/clients/peer$n.log"; then
        fail "the client did not shut down cleanly"
        show_logs "$n"
        return 1
    fi
    if ip netns exec "tnbtest$n" nft list table inet thinnetbird >/dev/null 2>&1; then
        fail "down left the firewall table behind"
        return 1
    fi
    rm -f "$STATE/clients/peer$n.pid"
}

test_management_port() {
    local n=6
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    create_namespace "$n"
    TNB_TEST_MGMT_URL="netbird.test:$ALT_PORT" start_client "$n"
    if ! wait_until client_connected "$n"; then
        fail "peer$n did not connect through management port $ALT_PORT"
        show_logs "$n"
        return 1
    fi
    if ! wait_until reachable "$n" "$IP2" 8080; then
        fail "peer$n could not reach peer2 through the tunnel"
        show_logs "$n"
        return 1
    fi
    stop_client "$n"
}

forward_reaches() {
    ip netns exec "tnbtest$1" curl -fsS --max-time 2 -o /dev/null \
        "http://127.0.0.1:19080/" 2>/dev/null
}

socks_reaches() {
    ip netns exec "tnbtest$1" curl -fsS --max-time 2 --socks5 127.0.0.1:19081 \
        -o /dev/null "http://$IP2:8080/" 2>/dev/null
}

test_proxies() {
    local n=7
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    create_namespace "$n"
    TNB_PORT_FORWARD="19080:${IP2}:8080" NB_SOCKS5_LISTENER_PORT=19081 \
        start_client "$n"
    if ! wait_until client_connected "$n"; then
        fail "peer$n did not connect"
        show_logs "$n"
        return 1
    fi
    if ! wait_until forward_reaches "$n"; then
        fail "the local port forward did not reach peer2"
        show_logs "$n"
        return 1
    fi
    if ! wait_until socks_reaches "$n"; then
        fail "the SOCKS5 proxy did not reach peer2"
        show_logs "$n"
        return 1
    fi
    stop_client "$n"
}

setup_key_attempted() {
    local log="$STATE/clients/peer$1.log"
    local count
    count="$(grep -c '^connected to' "$log" 2>/dev/null || true)"
    if [ "${count:-0}" -ge 2 ]; then return 0; fi
    grep -q '^disconnecting' "$log" 2>/dev/null &&
        grep -q '^up failed' "$log" 2>/dev/null
}

test_setup_key() {
    local n=8
    local id
    create_namespace "$n"
    TNB_CLIENT_DURATION=5 start_client "$n"
    if ! wait_until client_connected "$n"; then
        fail "peer$n did not connect"
        show_logs "$n"
        return 1
    fi
    if ! wait_until peer_registered "$n"; then
        fail "peer$n did not appear on the server"
        show_logs "$n"
        return 1
    fi
    id="$(api peer "$PAT" "peer$n" id)"
    if ! api del-peer "$PAT" "$id"; then
        fail "could not delete peer$n"
        return 1
    fi
    if ! wait_until setup_key_attempted "$n"; then
        fail "the client did not finish its reconnect attempt"
        show_logs "$n"
        return 1
    fi
    if [ "$(grep -c '^connected to' "$STATE/clients/peer$n.log" 2>/dev/null || true)" -ne 1 ]; then
        fail "the client registered again with the saved setup key"
        show_logs "$n"
        return 1
    fi
    if [ -n "$(api peer "$PAT" "peer$n" id)" ]; then
        fail "the deleted peer came back after the reconnect"
        return 1
    fi
    stop_client "$n"
}

official_bin() {
    if [ -n "${OFFICIAL_BIN:-}" ]; then
        [ -x "$OFFICIAL_BIN" ] || return 1
        echo "$OFFICIAL_BIN"
        return 0
    fi
    local cached="${TMPDIR:-/tmp}/thinnetbird-test-netbird-0.86.1"
    if [ ! -x "$cached" ]; then
        local tmp
        tmp="$(mktemp -d)"
        if ! curl -fsSL \
            "https://github.com/netbirdio/netbird/releases/download/v0.86.1/netbird_0.86.1_linux_amd64.tar.gz" \
            -o "$tmp/netbird.tar.gz" ||
            ! tar -xzf "$tmp/netbird.tar.gz" -C "$tmp" netbird ||
            ! install -m 755 "$tmp/netbird" "$cached"; then
            rm -rf "$tmp"
            return 1
        fi
        rm -rf "$tmp"
    fi
    echo "$cached"
}

block_ipv4_direct_paths() {
    nft delete table inet tnb_test_v6_underlay 2>/dev/null || true
    nft add table inet tnb_test_v6_underlay
    nft 'add chain inet tnb_test_v6_underlay forward { type filter hook forward priority -300; policy accept; }'
    nft add rule inet tnb_test_v6_underlay forward iifname vtnb11 oifname vtnb12 meta nfproto ipv4 drop
    nft add rule inet tnb_test_v6_underlay forward iifname vtnb12 oifname vtnb11 meta nfproto ipv4 drop
}

unblock_ipv4_direct_paths() {
    nft delete table inet tnb_test_v6_underlay 2>/dev/null || true
}

enable_ipv6_forwarding() {
    local file=/proc/sys/net/ipv6/conf/all/forwarding
    IPV6_FORWARD_ORIG="$(cat "$file")"
    if [ "$IPV6_FORWARD_ORIG" != 1 ]; then
        echo 1 > "$file"
    fi
}

restore_ipv6_forwarding() {
    if [ -n "${IPV6_FORWARD_ORIG:-}" ] && [ "$IPV6_FORWARD_ORIG" != 1 ]; then
        echo "$IPV6_FORWARD_ORIG" > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || true
    fi
    IPV6_FORWARD_ORIG=""
}

official_has_ip() {
    ip netns exec "tnbtest$1" ip -4 -o addr show 2>/dev/null | grep -q " $2/"
}

ipv6_peer_connected() {
    local n="$1" ip="$2"
    grep -qF " at [$ip]:" "$STATE/clients/peer$n.log" 2>/dev/null
}

ipv6_cleanup() {
    stop_client 11
    stop_client 12
    unblock_ipv4_direct_paths
    restore_ipv6_forwarding
}

test_ipv6() {
    local n=11 m=12
    local ipn ipm
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    create_ipv6_namespace "$n"
    create_ipv6_namespace "$m"
    enable_ipv6_forwarding
    block_ipv4_direct_paths
    start_client "$n"
    start_client "$m"
    if ! wait_until client_connected "$n" || ! wait_until client_connected "$m"; then
        fail "clients did not connect with IPv4 forwarding blocked"
        show_logs "$n" "$m"
        ipv6_cleanup
        return 1
    fi
    if ! wait_until ipv6_peer_connected "$n" "fd11:$m::2" ||
       ! wait_until ipv6_peer_connected "$m" "fd11:$n::2"; then
        fail "peers did not select the direct IPv6 path"
        show_logs "$n" "$m"
        ipv6_cleanup
        return 1
    fi
    ipn="$(peer_ip "$n")"
    ipm="$(peer_ip "$m")"
    start_http_servers "$n"
    start_http_servers "$m"
    if ! wait_until reachable "$m" "$ipn" 8080 ||
       ! wait_until reachable "$n" "$ipm" 8080; then
        fail "HTTP over the IPv6 direct path did not work"
        show_logs "$n" "$m"
        ipv6_cleanup
        return 1
    fi
    ipv6_cleanup
}

start_official() {
    local n="$1" official="$2"
    local dir="$STATE/clients/peer$n"
    mkdir -p "$dir" "$dir/var-lib"
    HOME="$dir" \
        ip netns exec "tnbtest$n" unshare -m sh -c "
            mount --make-rprivate /
            mount --bind $STATE/clients/hosts$n /etc/hosts
            mount --bind $STATE/clients/resolv.conf /etc/resolv.conf
            mount --bind $STATE/clients/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt
            mount -t tmpfs tmpfs /var/lib
            mkdir -p /var/lib/netbird
            mount --bind $dir/var-lib /var/lib/netbird
            exec $official up --foreground-mode --config $dir/config.json \
                --management-url https://netbird.test --setup-key '$KEY' \
                --hostname peer$n --disable-dns --log-file console
        " > "$STATE/clients/peer$n.log" 2>&1 &
    echo $! > "$STATE/clients/peer$n.pid"
}

test_official() {
    local n=9
    local official ip9
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    official="$(official_bin)" || {
        fail "could not find or download the official NetBird client"
        return 1
    }
    create_namespace "$n"
    start_official "$n" "$official"
    if ! wait_until peer_registered "$n"; then
        fail "the official client did not register"
        show_logs "$n"
        return 1
    fi
    ip9="$(api peer "$PAT" "peer$n" ip)"
    if [ -z "$ip9" ] || ! wait_until official_has_ip "$n" "$ip9"; then
        fail "the official client did not configure its overlay address"
        show_logs "$n"
        return 1
    fi
    ip netns exec "tnbtest$n" python3 -m http.server 8080 --bind "$ip9" \
        --directory "$STATE/www" > "$STATE/http-$n-8080.log" 2>&1 &
    echo $! >> "$STATE/http.pids"
    if ! wait_until reachable 1 "$ip9" 8080; then
        fail "ThinNetBird did not reach the official peer"
        show_logs 1 "$n"
        return 1
    fi
    if ! ip netns exec "tnbtest$n" curl -fsS --max-time 2 -o /dev/null \
        "http://$IP1:8080/" 2>/dev/null; then
        fail "the official peer did not reach ThinNetBird"
        show_logs 1 "$n"
        return 1
    fi
    stop_client "$n"
}

# Every offer without ICE credentials has to be answered: it may name another
# relay server than ours.
offers_without_ice_answered() {
    local n="$1" offers
    offers="$(count_in_log "$n" '^offer from .*ufrag=none')"
    [ "$offers" -gt 0 ] && [ "$(count_in_log "$n" 'answer queued')" -ge "$offers" ]
}

test_relay_only() {
    local n=14 m=15
    local official ip
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    official="$(official_bin)" || {
        fail "could not find or download the official NetBird client"
        return 1
    }
    create_namespace "$n"
    create_namespace "$m"
    TNB_DEBUG_ICE=1 start_client "$n"
    wait_until client_connected "$n"
    ip="$(peer_ip "$n")"
    start_http_servers "$n"
    start_official "$m" "$official"
    if ! wait_until reachable "$m" "$ip" 8080; then
        fail "the official client did not reach ThinNetBird with ICE"
        show_logs "$n" "$m"
        return 1
    fi
    stop_client "$m"
    NB_FORCE_RELAY=true start_official "$m" "$official"
    if ! wait_until offers_without_ice_answered "$n" || ! wait_until reachable "$m" "$ip" 8080; then
        fail "the official client without ICE was not answered or not reached"
        show_logs "$n" "$m"
        return 1
    fi
    stop_client "$m"
    stop_client "$n"
}

count_in_log() {
    grep -c "$2" "$STATE/clients/peer$1.log"
}

# The official client is stopped and loses its network, the way a phone sleeps.
# When it wakes up it offers before its relay is back, and repeats the offer.
test_wake() {
    local n=12 m=13
    local official ip offers answers candidates
    api policy "$PAT" all || { fail "could not restore the default policy"; return 1; }
    official="$(official_bin)" || {
        fail "could not find or download the official NetBird client"
        return 1
    }
    create_namespace "$n"
    create_namespace "$m"
    nft 'table inet tnb_test_direct { chain forward { type filter hook forward priority -300; }; }'
    nft add rule inet tnb_test_direct forward iifname "vtnb$n" oifname "vtnb$m" drop
    nft add rule inet tnb_test_direct forward iifname "vtnb$m" oifname "vtnb$n" drop
    TNB_DEBUG_ICE=1 start_client "$n"
    wait_until client_connected "$n"
    ip="$(peer_ip "$n")"
    start_http_servers "$n"
    start_official "$m" "$official"
    if ! wait_until reachable "$m" "$ip" 8080; then
        fail "the official client did not reach ThinNetBird"
        show_logs "$n" "$m"
        unblock_direct_paths
        return 1
    fi
    kill -STOP "$(cat "$STATE/clients/peer$m.pid")"
    ip link set "vtnb$m" down
    sleep 75
    offers="$(count_in_log "$n" '^offer from')"
    answers="$(count_in_log "$n" 'answer queued')"
    candidates="$(count_in_log "$n" 'candidate queued')"
    ip link set "vtnb$m" up
    kill -CONT "$(cat "$STATE/clients/peer$m.pid")"
    if ! wait_until reachable "$m" "$ip" 8080; then
        fail "the official client did not reach ThinNetBird after its sleep"
        show_logs "$n" "$m"
        unblock_direct_paths
        return 1
    fi
    sleep 3
    offers=$(($(count_in_log "$n" '^offer from') - offers))
    answers=$(($(count_in_log "$n" 'answer queued') - answers))
    unblock_direct_paths
    if [ "$offers" -eq 0 ] || [ "$answers" -ne "$offers" ]; then
        fail "$answers of $offers offers of the official client were answered after its sleep"
        show_logs "$n" "$m"
        return 1
    fi
    if [ "$(count_in_log "$n" 'candidate queued')" -le "$candidates" ]; then
        fail "the official client did not get our candidates again after its sleep"
        show_logs "$n" "$m"
        return 1
    fi
    stop_client "$m"
    stop_client "$n"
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
