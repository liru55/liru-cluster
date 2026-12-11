# 基盤提供イメージ

Liru Cluster が提供するコンテナイメージのビルド資産。
レジストリ＋Wasabi（フェーズ3後半その2の残件）が入るまでの間、
イメージは「ローカルVMで rootfs を作り、ノードへ tar を渡して
`docker import` する」形で配る。ビルドの重い処理はビルド機側で行い、
ノードへは結果（tar）だけを渡す方針。

ビルド時の注意（2026-12-11 の実測）: ビルド機の /tmp は 512MB の
tmpfs で、Samba rootfs（展開時 ~600MB）が収まらない。作業ディレクトリは
ディスク側に取ること（例: `TMPDIR=/var/tmp/imgbuild/tmp` を付けて
build.sh を呼ぶ）。~/workspace 配下も所有権変更（chown）の制限で
debootstrap が失敗するため使えない。

## liru/base（ベースイメージ）

`base/build.sh` が Debian bookworm の最小 rootfs（minbase +
ca-certificates + tzdata、タイムゾーン Asia/Tokyo、ユーザー app）を
tar で出す。ノード側の取り込み:

```sh
docker import \
  --change 'ENV LANG=C.UTF-8 TZ=Asia/Tokyo' \
  --change 'USER app' \
  --change 'WORKDIR /home/app' \
  --change 'CMD ["/bin/sh"]' \
  liru-base-rootfs.tar liru/base:1.0
```

## liru/samba（SMB ゲートウェイ）

`samba/build.sh` が Samba 入りの rootfs を作る。設定は `samba/smb.conf`、
起動処理は `samba/entrypoint.sh`（パスワードファイルからユーザー
`cluster` を用意して smbd をフォアグラウンド起動）。ノード側の取り込み:

```sh
docker import \
  --change 'ENV LANG=C.UTF-8 TZ=Asia/Tokyo' \
  --change 'EXPOSE 445/tcp' \
  --change 'CMD ["/usr/local/bin/smb-entrypoint.sh"]' \
  liru-samba-rootfs.tar liru/samba:1.0
```

配置はコントローラの配置定義で行う（共有用ボリュームを `/export/share`、
アーカイブと各ボリュームを読み取り専用で `/export/...` へ割り当てる）。
パスワードはホスト側の 0600 ファイルを `/run/secrets/smb_password` へ
読み取り専用で割り当てて渡す。値そのものは台帳にもイメージにも入れない。
