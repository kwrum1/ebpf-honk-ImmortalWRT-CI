#!/bin/sh
# Fetch the DPD control-plane sources from kwrum1/dpd-fw.
#
# The two DPD baselines live on two branches: X86 -> main, ROCKCHIP -> arm.
# The firmware repository keeps no copy of dpdctl.c or the kmod init/hotplug
# scripts; this script copies the package-shaped tree into ebpf/router-dataplane
# before the build.  Pin a build with DPD_REF=<sha>; the default follows the
# per-config branch.
set -eu

CONFIG="${WRT_CONFIG:-}"
case "$CONFIG" in
	X86) REF="${DPD_REF:-main}" ;;
	ROCKCHIP) REF="${DPD_REF:-arm}" ;;
	*) REF="${DPD_REF:-arm}" ;;
esac
REPO="${DPD_REPO:-https://github.com/kwrum1/dpd-fw.git}"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

git clone --quiet --depth 1 --branch "$REF" "$REPO" "$TMP/dpd"
REV=$(git -C "$TMP/dpd" rev-parse HEAD)

for pkg in router-dataplane; do
	rm -rf "$ROOT/ebpf/$pkg/src" "$ROOT/ebpf/$pkg/files"
	mkdir -p "$ROOT/ebpf/$pkg"
	cp -a "$TMP/dpd/packaging/$pkg/src" "$ROOT/ebpf/$pkg/"
	cp -a "$TMP/dpd/packaging/$pkg/files" "$ROOT/ebpf/$pkg/"
done

echo "fetch-dpd: $REPO $REF (config=${CONFIG:-unknown}) @ $REV"
