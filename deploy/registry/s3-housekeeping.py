#!/usr/bin/env python3
# Liru Cluster レジストリ用 Wasabi バケットの状態確認と後片付けスクリプト。
#
# - 対象バケットのオブジェクト一覧と未完了マルチパートアップロードを確認する。
# - abort-all で未完了マルチパートアップロードを全て Abort する
#   （レジストリの push 失敗や権限切り分けプローブの残骸の片付け用）。
# - 認証情報は CSV（0600）から読み、値は一切出力しない。
#
# usage:
#   s3-housekeeping.py list       状態表示
#   s3-housekeeping.py abort-all  未完了マルチパートを全て Abort
#
# 環境変数:
#   WASABI_REGISTRY_CSV  認証情報 CSV のパス
#                        （既定: ~/liru-cluster/wasabi-registry-credentials.csv）
import csv, os, sys
import boto3

CSV_PATH = os.environ.get(
    "WASABI_REGISTRY_CSV",
    os.path.expanduser("~/liru-cluster/wasabi-registry-credentials.csv"),
)
BUCKET = "example-cluster-registry"
ENDPOINT = "https://s3.eu-central-1.wasabisys.com"
REGION = "eu-central-1"


def make_client():
    with open(CSV_PATH, newline="") as f:
        rows = [r for r in csv.reader(f) if r and not r[0].startswith("#")]
    if rows and rows[0][0].strip().lower() == "user name":
        rows = rows[1:]
    return boto3.client(
        "s3",
        endpoint_url=ENDPOINT,
        region_name=REGION,
        aws_access_key_id=rows[0][1].strip(),
        aws_secret_access_key=rows[0][2].strip(),
    )


def cmd_list(s3):
    objs = []
    token = None
    while True:
        kw = {"Bucket": BUCKET}
        if token:
            kw["ContinuationToken"] = token
        resp = s3.list_objects_v2(**kw)
        objs.extend(resp.get("Contents", []))
        if not resp.get("IsTruncated"):
            break
        token = resp.get("NextContinuationToken")
    total = sum(o["Size"] for o in objs)
    print(f"objects={len(objs)} total_bytes={total}")
    for o in objs:
        print(f"  {o['Key']} {o['Size']}")
    ups = s3.list_multipart_uploads(Bucket=BUCKET).get("Uploads", [])
    print(f"multipart_uploads={len(ups)}")
    for u in ups:
        print(f"  key={u['Key']} initiated={u['Initiated']}")


def cmd_abort_all(s3):
    ups = s3.list_multipart_uploads(Bucket=BUCKET).get("Uploads", [])
    print(f"found={len(ups)}")
    for u in ups:
        s3.abort_multipart_upload(Bucket=BUCKET, Key=u["Key"], UploadId=u["UploadId"])
        print(f"  aborted key={u['Key']}")
    ups2 = s3.list_multipart_uploads(Bucket=BUCKET).get("Uploads", [])
    print(f"remaining={len(ups2)}")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "list"
    client = make_client()
    if mode == "list":
        cmd_list(client)
    elif mode == "abort-all":
        cmd_abort_all(client)
    else:
        print(f"unknown mode: {mode}", file=sys.stderr)
        sys.exit(1)
