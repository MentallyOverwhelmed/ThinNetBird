#!/usr/bin/env bash
# Runs a command inside an isolated network namespace.
#
# The client needs the WireGuard module of the kernel, and a container does
# not have the "wireguard" family in NETLINK_GENERIC, so the tests run in a
# network namespace of the host: the module is shared with the host, but the
# interfaces, the routes and the traffic stay isolated from it.
#
# The namespace gets a veth pair with a NAT on the host, so the peers are
# reached exactly like from the real network.
#
# Usage:
#   ./scripts/test-netns.sh [--keep] -- <command> [args...]
#
# The namespace is called "tnb-test", the host side of the pair "tnbt0" and
# the namespace side "tnbt1".
set -euo pipefail

NS="tnb-test"
HOST_IF="tnbt0"
NS_IF="tnbt1"
SUBNET="10.99.99.0/30"
HOST_ADDR="10.99.99.2"
NS_ADDR="10.99.99.1"

KEEP=0
if [ "${1:-}" = "--keep" ]; then
    KEEP=1
    shift
fi
if [ "${1:-}" = "--" ]; then
    shift
fi
if [ $# -eq 0 ]; then
    echo "usage: $0 [--keep] -- <command> [args...]" >&2
    exit 2
fi

cleanup() {
    if [ "$KEEP" = "1" ]; then
        echo "namespace $NS kept (cleanup with: $0 --cleanup)" >&2
        return
    fi
    ip netns del "$NS" 2>/dev/null || true
    rm -f "/etc/netns/$NS/resolv.conf" 2>/dev/null || true
    ip link del "$HOST_IF" 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s "$SUBNET" -j MASQUERADE 2>/dev/null || true
    iptables -D FORWARD -i "$HOST_IF" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -o "$HOST_IF" -j ACCEPT 2>/dev/null || true
}

if [ "${1:-}" = "--cleanup" ]; then
    KEEP=0
    cleanup
    exit 0
fi

cleanup
trap cleanup EXIT

# The namespace needs the kernel module, the host does the routing.
ip netns add "$NS"

# The resolver of the host listens on the loopback of the host, which the
# namespace cannot reach, so the namespace gets its own.
mkdir -p "/etc/netns/$NS"
cat > "/etc/netns/$NS/resolv.conf" <<EOF
nameserver 1.1.1.1
nameserver 8.8.8.8
EOF
ip link add "$HOST_IF" type veth peer name "$NS_IF"
ip link set "$NS_IF" netns "$NS"

ip addr add "$HOST_ADDR/30" dev "$HOST_IF"
ip link set "$HOST_IF" up

ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$NS_ADDR/30" dev "$NS_IF"
ip netns exec "$NS" ip link set "$NS_IF" up
ip netns exec "$NS" ip route add default via "$HOST_ADDR"

# Outbound traffic of the namespace is masqueraded, so the peers see the
# public address of the host.
sysctl -qw net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s "$SUBNET" -j MASQUERADE
iptables -I FORWARD -i "$HOST_IF" -j ACCEPT
iptables -I FORWARD -o "$HOST_IF" -j ACCEPT

echo "== network namespace $NS ready =="
ip netns exec "$NS" ip -br addr
ip netns exec "$NS" ip route

# The command is not exec'ed, so the cleanup runs when it finishes.
ip netns exec "$NS" "$@"
