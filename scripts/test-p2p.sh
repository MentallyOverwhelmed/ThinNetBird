#!/usr/bin/env bash
# Checks the tunnel between two of our own clients, in two isolated
# containers.
#
# The containers have the network of the user space of podman (pasta), a
# network of their own: the peers reach each other through the signal
# server and the checks of the ICE, like two machines in different
# networks. The tunnel that is built between them is the real one: the
# handshake of WireGuard and the transport with the cipher of our own.
#
# Usage:
#   NB_SETUP_KEY=... ./scripts/test-p2p.sh [seconds]
#
# The key of the setup is only in the environment: it is never written in
# the disk.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WAIT="${1:-60}"
NAME_A="tnb-p2p-a"
NAME_B="tnb-p2p-b"
IMAGE="docker.io/library/alpine:3.21"

if [ -z "${NB_SETUP_KEY:-}" ]; then
    echo "the key of the setup is needed in NB_SETUP_KEY" >&2
    exit 2
fi

cleanup() {
    podman kill "$NAME_A" "$NAME_B" >/dev/null 2>&1
    podman rm -f "$NAME_A" "$NAME_B" >/dev/null 2>&1
}
trap cleanup EXIT

# Each peer needs its own directory: the key of the peer is in it.
rm -rf /tmp/tnb-p2p
mkdir -p /tmp/tnb-p2p/a /tmp/tnb-p2p/b
for side in a b; do
    cp "$ROOT/dist/x86_64-unknown-linux-musl/thinnetbird" "/tmp/tnb-p2p/$side/tnb" || exit 1
done

run_one() {
    local name="$1" side="$2"
    podman run -d --name "$name" --network=pasta --platform linux/amd64 \
        --cap-add=NET_ADMIN \
        -v /etc/ssl/certs/ca-certificates.crt:/etc/pki/tls/certs/ca-bundle.crt:ro \
        -v "/tmp/tnb-p2p/$side":/work -w /work \
        -e NB_SETUP_KEY="$NB_SETUP_KEY" -e NB_CONFIG=/work/state.json \
        "$IMAGE" sh -c './tnb -m ${NB_MANAGEMENT_URL:-api.netbird.io} up' >/dev/null || return 1
}

# The second one starts first: the first one has to see it in the map of
# the network, that is downloaded when the client logs in.
run_one "$NAME_B" b || { echo "the container B did not start"; exit 1; }
sleep 20
run_one "$NAME_A" a || { echo "the container A did not start"; exit 1; }

echo "waiting $WAIT seconds for the tunnel..."
sleep "$WAIT"

# The address of the peer of each one: the other container.
a_ip=$(podman exec "$NAME_A" sh -c "ip -4 -o addr show thinwg0 | awk '{print \$4}'" 2>/dev/null)
b_ip=$(podman exec "$NAME_B" sh -c "ip -4 -o addr show thinwg0 | awk '{print \$4}'" 2>/dev/null)
echo "the overlay of A: $a_ip"
echo "the overlay of B: $b_ip"

if [ -z "$a_ip" ] || [ -z "$b_ip" ]; then
    echo "FAIL: one of the clients has no interface"
    podman logs "$NAME_A" 2>&1 | grep -vE "candidate|stun" | tail -5
    exit 1
fi

# The traffic goes from A to B through the tunnel.
podman exec "$NAME_A" sh -c "ping -c 3 -W 3 ${b_ip%%/*}" 2>&1 | tail -4
if podman exec "$NAME_A" sh -c "ping -c 3 -W 3 ${b_ip%%/*}" >/dev/null 2>&1; then
    echo "OK: the tunnel carries the traffic"
    exit 0
fi

echo "FAIL: the traffic does not go through the tunnel"
podman logs "$NAME_A" 2>&1 | grep -vE "candidate|stun" | tail -15
exit 1
