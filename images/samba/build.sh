#!/bin/sh
# Liru Cluster SMB ゲートウェイイメージ（liru/samba）の rootfs を作るスクリプト。
#
# ローカルVM（ビルド機）で実行する。debootstrap で Debian bookworm の
# rootfs を組み、samba を入れ、設定とエントリポイントを焼き込んで
# tar にして出力する。ノード側では docker import でイメージ化する。
#
# 使い方: ./build.sh [出力tarパス]（既定: ./liru-samba-rootfs.tar）
set -eu

OUT="${1:-./liru-samba-rootfs.tar}"
SUITE="bookworm"
MIRROR="${DEBIAN_MIRROR:-http://deb.debian.org/debian}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ROOTFS="$WORK/rootfs"

echo "==> debootstrap ($SUITE, minbase + samba)"
debootstrap --variant=minbase \
    --include=samba,samba-common-bin,ca-certificates,tzdata \
    "$SUITE" "$ROOTFS" "$MIRROR"

echo "==> ゲートウェイの焼き込み"
cp "$HERE/smb.conf" "$ROOTFS/etc/samba/smb.conf"
cp "$HERE/entrypoint.sh" "$ROOTFS/usr/local/bin/smb-entrypoint.sh"
chmod +x "$ROOTFS/usr/local/bin/smb-entrypoint.sh"
mkdir -p "$ROOTFS/export/share" "$ROOTFS/export/archive" "$ROOTFS/export/volumes" "$ROOTFS/export/docker/volumes"
cp "$HERE/README-export.txt" "$ROOTFS/export/README.txt"
cp "$ROOTFS/usr/share/zoneinfo/Asia/Tokyo" "$ROOTFS/etc/localtime"
echo "Asia/Tokyo" > "$ROOTFS/etc/timezone"
rm -rf "$ROOTFS/var/lib/apt/lists/"* "$ROOTFS/var/cache/apt/archives/"*.deb
rm -rf "$ROOTFS/var/log/"*.log "$ROOTFS/tmp/"*

echo "==> tar 化: $OUT"
tar --numeric-owner -C "$ROOTFS" -cf "$OUT" .
echo "完了: $OUT"
