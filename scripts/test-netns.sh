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
    # The rule of the source depends on the address the host has in the
    # network, which changes: every rule of the namespace goes away.
    while iptables -t nat -D POSTROUTING -s "$SUBNET" -o wlp9s0 -j SNAT --to-source 10.45.90.175 2>/dev/null; do :; done
    while iptables -t nat -D POSTROUTING -s "$SUBNET" -o wlp9s0 -j SNAT --to-source 10.45.80.19 2>/dev/null; do :; done
    while iptables -t nat -D POSTROUTING -s "$SUBNET" -j SNAT --to-source 10.45.90.175 2>/dev/null; do :; done
    while iptables -t nat -D POSTROUTING -s "$SUBNET" -j SNAT --to-source 10.45.80.19 2>/dev/null; do :; done
    iptables -D FORWARD -i "$HOST_IF" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -o "$HOST_IF" -j ACCEPT 2>/dev/null || true
    ip rule del priority 51 iif "$HOST_IF" lookup 223 2>/dev/null || true
    ip rule del priority 50 iif "$HOST_IF" to 100.126.0.0/16 lookup main 2>/dev/null || true
    if command -v nft > /dev/null 2>&1; then
        nft delete table inet tnbtest 2>/dev/null || true
    fi
    if command -v firewall-cmd > /dev/null 2>&1; then
        # The source goes back to the zone it was in, so the host keeps
        # the firewall it had.
        firewall-cmd --zone=trusted --remove-source="$SUBNET" > /dev/null 2>&1 || true
        if [ -n "${PREV_ZONE:-}" ]; then
            firewall-cmd --zone="$PREV_ZONE" --add-source="$SUBNET" > /dev/null 2>&1 || true
        fi
    fi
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
# namespace cannot reach, so the namespace gets its own: the router of
# the network, which forwards the queries.
# The resolver of the network of the peers is the one that answers: the
# router of the network the peers are in.
RESOLVER=100.126.242.183
mkdir -p "/etc/netns/$NS"
cat > "/etc/netns/$NS/resolv.conf" <<EOF
nameserver $RESOLVER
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

# The traffic of the namespace leaves the host directly, not through the
# tunnel of the other clients: the rule that sends it to the table of the
# exit node of the host would swallow it, and the peers would see the
# address of the exit node instead of the one of the host.
#
# The table holds the default route of the host, so the traffic leaves the
# same way the traffic of the host does.
DIRECT_TABLE=223
# The route of the host that leaves the network: the one with a gateway
# that is in the network of the interface, so the traffic can go out.
GATEWAY=""
GATEWAY_IF=""
# The way out of the host: the route that the rules of the host give for a
# public address. The default route may live in a table of its own.
EGRESS="$(ip route get 1.1.1.1 2>/dev/null)"
GATEWAY="$(echo "$EGRESS" | awk '{for (i = 1; i < NF; i++) if ($i == "via") {print $(i + 1); exit}}')"
GATEWAY_IF="$(echo "$EGRESS" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')"
if [ -n "$GATEWAY" ] && [ -n "$GATEWAY_IF" ] \
    && ! ip route get "$GATEWAY" 2>/dev/null | grep -q "dev $GATEWAY_IF"; then
    # The gateway is not reached through that interface.
    GATEWAY=""
    GATEWAY_IF=""
fi
if [ -z "$GATEWAY" ]; then
    # No default route with a gateway of its own: the network of the
    # peers is the one that works.
    GATEWAY=10.45.90.1
    GATEWAY_IF=wlp9s0
fi
if [ -n "$GATEWAY" ] && [ -n "$GATEWAY_IF" ]; then
    # The source of the route is the address the host uses with that
    # gateway, so the kernel accepts the route.
    ROUTE_SRC="$(ip route get "$GATEWAY" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')"
    if [ -n "$ROUTE_SRC" ]; then
        ip route replace table "$DIRECT_TABLE" default via "$GATEWAY" dev "$GATEWAY_IF" src "$ROUTE_SRC" \
            || echo "could not add the direct route to the table $DIRECT_TABLE" >&2
    else
        ip route replace table "$DIRECT_TABLE" default via "$GATEWAY" dev "$GATEWAY_IF" \
            || echo "could not add the direct route to the table $DIRECT_TABLE" >&2
    fi
    ip rule add priority 51 iif "$HOST_IF" lookup "$DIRECT_TABLE" 2>/dev/null \
        || echo "could not add the rule of the namespace" >&2
    # The traffic of the network of the peers goes through the tunnel of
    # the host, so the resolver of that network answers.
    ip rule add priority 50 iif "$HOST_IF" to 100.126.0.0/16 lookup main 2>/dev/null \
        || echo "could not add the rule of the network of the peers" >&2
    # The source of the traffic is rewritten to the address of the host in
    # the network of the gateway, so the reply comes back to the host and
    # the connection tracking returns it to the namespace.
    HOST_ADDR_OUT="$(ip -4 addr show "$GATEWAY_IF" | awk '/inet/ {print $2}' | cut -d/ -f1 | head -1)"
    if [ -n "$HOST_ADDR_OUT" ]; then
        iptables -t nat -A POSTROUTING -s "$SUBNET" -o "$GATEWAY_IF" \
            -j SNAT --to-source "$HOST_ADDR_OUT" 2>/dev/null \
            || echo "could not add the SNAT rule of the namespace" >&2
    fi
fi

# The firewall of the host rejects the traffic that it forwards with an
# "admin prohibited filter". A chain of its own, before the one of the
# firewall, accepts the traffic of the namespace.
if command -v nft > /dev/null 2>&1; then
    nft delete table inet tnbtest 2>/dev/null || true
    nft add table inet tnbtest 2>/dev/null || true
    nft add chain inet tnbtest forward "{ type filter hook forward priority -50; policy accept; }" 2>/dev/null || true
fi

if command -v firewall-cmd > /dev/null 2>&1; then
    ZONE="$(firewall-cmd --get-zone-of-interface="$HOST_IF" 2>/dev/null || true)"
    if [ -z "$ZONE" ]; then
        ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || true)"
    fi
    if [ -n "$ZONE" ]; then
        # The source of the traffic has to be in a zone that allows the
        # forwarding, so it moves to the trusted one.
        PREV_ZONE="$ZONE"
        export PREV_ZONE
        # The source moves to the trusted zone: it may be in another one
        # from a previous run, and a source belongs to a single zone.
        if ! firewall-cmd --zone=trusted --change-source="$SUBNET" > /dev/null 2>&1; then
            for zone in $(firewall-cmd --get-zones 2>/dev/null); do
                firewall-cmd --zone="$zone" --remove-source="$SUBNET" > /dev/null 2>&1 || true
            done
            firewall-cmd --zone=trusted --add-source="$SUBNET" > /dev/null 2>&1 || true
        fi
        firewall-cmd --zone=trusted --change-interface="$HOST_IF" > /dev/null 2>&1 || true
    fi
fi

echo "== network namespace $NS ready =="
ip netns exec "$NS" ip -br addr
ip netns exec "$NS" ip route

# The command is not exec'ed, so the cleanup runs when it finishes.
ip netns exec "$NS" "$@"
