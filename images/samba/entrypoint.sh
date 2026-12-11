#!/bin/sh
# SMB ゲートウェイのエントリポイント。
#
# /run/secrets/smb_password（ホスト側 0600 ファイルの読み取り専用 bind）に
# パスワードがあれば、Samba ユーザー cluster を用意してから smbd を
# フォアグラウンドで起動する。パスワードの値はログに出さない。
set -eu

PASS_FILE="${SMB_PASSWORD_FILE:-/run/secrets/smb_password}"
SMB_USER="${SMB_USER:-cluster}"

if [ -f "$PASS_FILE" ]; then
    if ! id "$SMB_USER" >/dev/null 2>&1; then
        useradd --no-create-home --shell /usr/sbin/nologin "$SMB_USER"
    fi
    # smbpasswd はパスワードを標準入力から2回読む。値は変数経由のみで扱う。
    pw="$(cat "$PASS_FILE")"
    printf '%s\n%s\n' "$pw" "$pw" | smbpasswd -a -s "$SMB_USER" >/dev/null
    unset pw
    smbpasswd -e "$SMB_USER" >/dev/null
    echo "smb: user '$SMB_USER' ready"
else
    echo "smb: password file not found ($PASS_FILE); user is not provisioned" >&2
fi

mkdir -p /export/share /export/archive /export/volumes /export/docker/volumes
# smbd を PID 1 で直接 exec すると setsid に失敗して起動できない
# （"Failed to create session"）。シェルを PID 1 に残し、smbd は子として
# フォアグラウンド相当（-F）で起動して wait する。終了シグナルは転送する。
smbd -F --configfile=/etc/samba/smb.conf --debug-stdout --debuglevel=1 &
SMBD_PID=$!
trap 'kill "$SMBD_PID" 2>/dev/null || true' TERM INT
wait "$SMBD_PID"
