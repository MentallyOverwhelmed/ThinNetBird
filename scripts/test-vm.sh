#!/usr/bin/env bash
# Runs the client inside a real virtual machine, with QEMU.
#
# The Docker validation runs the binaries with the emulation of the user
# space (qemu-user), that is not a machine: the kernel, the processes and
# the calls of the system are the real ones of the architecture. Here the
# machine is a whole system, with its own kernel, booted from an initramfs
# that has only the client and the busybox of Alpine, without disk and
# with the network of the user space of QEMU.
#
# The machine is completely isolated: it has no disk, and the network of
# the user space of QEMU is a network of its own (10.0.2.0/24 ⇒ the
# server of names is 10.0.2.3).
#
# With NB_SETUP_KEY in the environment, the machine also logs in with the
# real management server, so the whole protocol is checked in the
# architecture, with nothing of the host.
#
# Usage:
#   scripts/test-vm.sh [target...]
#   scripts/test-vm.sh --network <target>   with the network of the user space
#
# The kernels and the root files are downloaded once into .vm/.

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VM="$ROOT/.vm"
ALPINE_VERSION="3.21.4"

# rust target | qemu | machine | cpu | the kernel | the root file
TARGETS=(
  "x86_64-unknown-linux-musl|x86_64|pc|qemu64|x86_64|x86_64"
  "i686-unknown-linux-musl|i386|pc|qemu32|x86|x86"
  "aarch64-unknown-linux-musl|aarch64|virt|cortex-a57|aarch64|aarch64"
  "arm-unknown-linux-musleabihf|arm|virt|cortex-a15|armv7|armv7"
)

NETWORK=0
if [ "${1:-}" = "--network" ]; then
  NETWORK=1
  shift
fi

mkdir -p "$VM"

download() {
  local url="$1" out="$2"
  if [ ! -f "$out" ]; then
    echo "  downloading $(basename "$out")"
    curl -sSL -o "$out" "$url" || return 1
  fi
}

# The pieces of a machine: the kernel, the root file and the initramfs.
prepare() {
  local target="$1" kernel="$2" rootfs="$3"
  local dir="$VM/$target"

  download "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/$kernel/netboot/vmlinuz-lts" \
    "$dir/vmlinuz-lts" || return 1
  download "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/$kernel/netboot/initramfs-lts" \
    "$dir/initramfs-lts" || return 1
  download "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/$rootfs/alpine-minirootfs-$ALPINE_VERSION-$rootfs.tar.gz" \
    "$dir/rootfs.tar.gz" || return 1

  # The root file with the client inside.
  rm -rf "$dir/root"
  mkdir -p "$dir/root"
  tar -xzf "$dir/rootfs.tar.gz" -C "$dir/root" || return 1
  cp "$ROOT/dist/$target/thinnetbird" "$dir/root/tnb" || return 1
  if [ -n "${NB_SETUP_KEY:-}" ]; then
    printf '%s' "$NB_SETUP_KEY" > "$dir/root/tnb-key"
  fi

  cat > "$dir/root/init" <<'INIT'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
/bin/busybox mkdir -p /proc /sys /dev /tmp
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sys /sys
/bin/busybox mount -t devtmpfs dev /dev 2>/dev/null || true
# Los modulos de la red, que estan en el initramfs de Alpine.
/bin/busybox modprobe e1000 2>/dev/null
/bin/busybox modprobe virtio_net 2>/dev/null
/bin/busybox modprobe virtio_pci 2>/dev/null
/bin/busybox modprobe virtio_mmio 2>/dev/null
/bin/busybox sleep 2
ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up 2>/dev/null
ip addr add 10.0.2.15/24 dev eth0 2>/dev/null
ip link set eth0 up 2>/dev/null
route add default gw 10.0.2.2 2>/dev/null
ip route add default via 10.0.2.2 dev eth0 2>/dev/null
echo "nameserver 10.0.2.3" > /etc/resolv.conf
echo "=== la maquina virtual de ThinNetBird ==="
uname -a
echo "--- el self test:"
/tnb selftest
echo "--- el codigo de salida: $?"
if [ -f /tnb-key ]; then
  echo "--- la resolucion del servidor:"
  /tnb resolve ${NB_MANAGEMENT_URL:-api.netbird.io}
  echo "--- la conexion con el servidor:"
  NB_SETUP_KEY="$(cat /tnb-key)" NB_CONFIG=/state/state.json TNB_SYNC=1 /tnb -m ${NB_MANAGEMENT_URL:-api.netbird.io} up 2>&1 | head -20
  echo "--- el codigo de salida: $?"
fi
echo "=== fin de la prueba ==="
/bin/busybox sleep 1
/bin/busybox poweroff -f
INIT
  chmod +x "$dir/root/init"

  # El cpio de ours goes behind the initramfs of Alpine, that has the
  # modules of the kernel.
  (cd "$dir/root" && find . | cpio -o -H newc 2>/dev/null | gzip -1) > "$dir/ours.cpio.gz"
  cat "$dir/initramfs-lts" "$dir/ours.cpio.gz" > "$dir/initramfs.cpio.gz"
  return 0
}

run_one() {
  local target="$1" qemu_name="$2" machine="$3" cpu="$4" kernel="$5" rootfs="$6"
  local dir="$VM/$target"

  if ! prepare "$target" "$kernel" "$rootfs"; then
    printf '  %-32s FAIL (no se pudo preparar)\n' "$target"
    return 1
  fi

  local console="ttyAMA0"
  case "$qemu_name" in
    x86_64|i386) console="ttyS0" ;;
  esac

  # The device of la red: the kernel of x86 tiene el e1000 y el de las
  # maquinas de ARM solo el virtio.
  local netdev="-net none"
  if [ "$NETWORK" = "1" ]; then
    case "$qemu_name" in
      x86_64|i386) netdev="-netdev user,id=net0 -device e1000,netdev=net0" ;;
      *) netdev="-netdev user,id=net0 -device virtio-net-device,netdev=net0" ;;
    esac
  fi

  local out
  out=$(timeout 300 "qemu-system-$qemu_name" -M "$machine" -cpu "$cpu" -m 512 \
    -nographic -no-reboot \
    -kernel "$dir/vmlinuz-lts" -initrd "$dir/initramfs.cpio.gz" \
    -append "console=$console rdinit=/init" $netdev 2>&1)
  local rc=$?

  if echo "$out" | grep -q "x25519       ok" && echo "$out" | grep -q "box          ok"; then
    printf '  %-32s OK   %s\n' "$target" "$(echo "$out" | grep -m1 'Linux (none)')"
    if [ "$NETWORK" = "1" ] && [ -n "${NB_SETUP_KEY:-}" ]; then
      if echo "$out" | grep -q "synced with"; then
        echo "      y la conexion con el servidor real: OK"
      else
        printf '  %-32s FAIL (la conexion con el servidor)\n' "$target"
        echo "$out" | tail -12 | sed 's/^/      /'
        return 1
      fi
    fi
    return 0
  fi
  printf '  %-32s FAIL (rc=%s)\n' "$target" "$rc"
  echo "$out" | tail -12 | sed 's/^/      /'
  return 1
}

echo "== maquinas virtuales (QEMU) =="
fails=0
if [ $# -gt 0 ]; then
  for want in "$@"; do
    for row in "${TARGETS[@]}"; do
      IFS='|' read -r target qemu_name machine cpu kernel rootfs <<< "$row"
      [ "$target" = "$want" ] || continue
      run_one "$target" "$qemu_name" "$machine" "$cpu" "$kernel" "$rootfs" || fails=$((fails + 1))
    done
  done
else
  for row in "${TARGETS[@]}"; do
    IFS='|' read -r target qemu_name machine cpu kernel rootfs <<< "$row"
    run_one "$target" "$qemu_name" "$machine" "$cpu" "$kernel" "$rootfs" || fails=$((fails + 1))
  done
fi
echo "== $fails fallos =="
exit $((fails > 0))
