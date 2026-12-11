#!/bin/bash
# Liru Cluster レジストリ（公式 registry:2）の起動スクリプト。
#
# - 実体は S3 ドライバで Wasabi バケットに置く（イメージの正本は Wasabi）。
# - Wasabi の認証情報は CSV（0600）から起動時にだけ読み、環境変数へ渡す。
#   値そのものはこのスクリプトにも unit にも書かない。
# - 公開は Tailscale インターフェースのアドレスだけにバインドする。
# - 認証は htpasswd（bcrypt）。証明書はクラスタ CA 発行のものを使う。
set -eu

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
CRED_CSV="${WASABI_REGISTRY_CSV:-$BASE_DIR/../wasabi-registry-credentials.csv}"
REGISTRY_NAME="${REGISTRY_NAME:-liru-registry}"
REGISTRY_BIND="${REGISTRY_BIND:-100.76.253.85:47640}" # host ネットワークでの待ち受け先（Tailscale のみ）
S3_BUCKET="${S3_BUCKET:-liru-cluster-registry}"
S3_REGION="${S3_REGION:-eu-central-1}"
S3_ENDPOINT="${S3_ENDPOINT:-https://s3.eu-central-1.wasabisys.com}"

# CSV の2列目（Access Key）と3列目（Secret Key）を読み取る。値は標準出力に出さない。
read_s3_keys() {
  python3 - "$CRED_CSV" <<'PYEOF'
import csv, sys
with open(sys.argv[1], newline="") as f:
    rows = [r for r in csv.reader(f) if r and not r[0].startswith("#")]
# 1行目がヘッダー（User Name,...）なら読み飛ばす
if rows and rows[0][0].strip().lower() == "user name":
    rows = rows[1:]
data = rows[0]
print(data[1].strip())
print(data[2].strip())
PYEOF
}

mapfile -t KEYS < <(read_s3_keys)
S3_ACCESS_KEY="${KEYS[0]}"
S3_SECRET_KEY="${KEYS[1]}"
if [ -z "$S3_ACCESS_KEY" ] || [ -z "$S3_SECRET_KEY" ]; then
  echo "S3 キーを CSV から読み取れませんでした: $CRED_CSV" >&2
  exit 1
fi

docker rm -f "$REGISTRY_NAME" >/dev/null 2>&1 || true

# ネットワークは host を使う。このノード（cocoa-docker-1）では Docker ブリッジ
# からの外向き通信が成立しない（NAT 越しの egress が通らない）ことを実機で
# 確認したため。代わりにレジストリ自身の待ち受けを Tailscale アドレスだけへ
# 絞る（REGISTRY_HTTP_ADDR）ので、公開範囲は従来どおり Tailscale 内のみ。
docker run -d \
  --name "$REGISTRY_NAME" \
  --restart unless-stopped \
  --network host \
  -v "$BASE_DIR:/registry:ro" \
  -e REGISTRY_HTTP_ADDR="$REGISTRY_BIND" \
  -e REGISTRY_STORAGE=s3 \
  -e REGISTRY_STORAGE_S3_ACCESSKEY="$S3_ACCESS_KEY" \
  -e REGISTRY_STORAGE_S3_SECRETKEY="$S3_SECRET_KEY" \
  -e REGISTRY_STORAGE_S3_REGION="$S3_REGION" \
  -e REGISTRY_STORAGE_S3_REGIONENDPOINT="$S3_ENDPOINT" \
  -e REGISTRY_STORAGE_S3_BUCKET="$S3_BUCKET" \
  -e REGISTRY_STORAGE_S3_SECURE=true \
  -e REGISTRY_AUTH=htpasswd \
  -e REGISTRY_AUTH_HTPASSWD_REALM="Liru Cluster Registry" \
  -e REGISTRY_AUTH_HTPASSWD_PATH=/registry/htpasswd \
  -e REGISTRY_HTTP_TLS_CERTIFICATE=/registry/tls.crt \
  -e REGISTRY_HTTP_TLS_KEY=/registry/tls.key \
  registry:2

echo "registry started: $REGISTRY_BIND (bucket: $S3_BUCKET)"
