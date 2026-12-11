#!/bin/sh
# Liru Cluster ベースイメージ（liru/base）の rootfs を作るスクリプト。
#
# ローカルVM（ビルド機）で実行する。Docker は使わず debootstrap で
# Debian bookworm の最小 rootfs を組み、tar にして出力する。
# ノード側では docker import でイメージ化する（README.md 参照）。
#
# 中身の方針（DESIGN.md 5.3）:
# - minbase + ca-certificates + tzdata（証明書と時刻まわりを土台で一元化）
# - タイムゾーンは Asia/Tokyo、ロケールは C.UTF-8
# - 実行ユーザー app（uid/gid 1000）を用意する
#
# 使い方: ./build.sh [出力tarパス]（既定: ./liru-base-rootfs.tar）
set -eu

OUT="${1:-./liru-base-rootfs.tar}"
SUITE="bookworm"
MIRROR="${DEBIAN_MIRROR:-http://deb.debian.org/debian}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ROOTFS="$WORK/rootfs"

echo "==> debootstrap ($SUITE, minbase + ca-certificates,tzdata)"
debootstrap --variant=minbase --include=ca-certificates,tzdata \
    "$SUITE" "$ROOTFS" "$MIRROR"

echo "==> 土台の整備（タイムゾーン、ユーザー、後片付け）"
# タイムゾーン: Asia/Tokyo に固定する（フリートの標準）。
cp "$ROOTFS/usr/share/zoneinfo/Asia/Tokyo" "$ROOTFS/etc/localtime"
echo "Asia/Tokyo" > "$ROOTFS/etc/timezone"
# 実行ユーザー app（uid/gid 1000）。
echo 'app:x:1000:1000::/home/app:/bin/sh' >> "$ROOTFS/etc/passwd"
echo 'app:x:1000:' >> "$ROOTFS/etc/group"
mkdir -p "$ROOTFS/home/app"
chown 1000:1000 "$ROOTFS/home/app"
# apt の残骸を落として小さく保つ。
rm -rf "$ROOTFS/var/lib/apt/lists/"* "$ROOTFS/var/cache/apt/archives/"*.deb
rm -rf "$ROOTFS/var/log/"*.log "$ROOTFS/tmp/"*

echo "==> tar 化: $OUT"
# 所有者は実ファイルのまま（ほぼ root、/home/app だけ 1000:1000）で数値記録する。
tar --numeric-owner -C "$ROOTFS" -cf "$OUT" .
echo "完了: $OUT"
