# Liru Cluster クラスタビュー

ノード一覧（状態・CPU・メモリ・ディスク）とコンテナ一覧（配置・状態）と
ボリューム一覧（所在・同期状態・使用量）を見るだけの最小画面。
フェーズ1の残件として、フェーズ2後半で実装した。
ボリュームの所在（正本／複製ノード）と同期状態の表示はビュー改善
（2026-12-11）で追加した。同期状態は台帳の shards 表の集計であり、
コントローラの `GET /api/volumes` が `shard_sync` として付けて返す。
ノード別分布（どのノードに何チャンク・何バイト置かれているか）の表示は
分布表示（2026-12-11）で追加した。同じく shards 表の集計で、
`shard_distribution` として付いて返る。正本は全チャンク、複製は
同期済み（synced）のチャンクだけを数える。バイト数は実体
（平文）の大きさで、正本側の合計はボリュームの使用量と一致する。

## 構成

- バックエンド（このディレクトリの Rust バイナリ）:
  エンドポイント定義は Liru Runtime の `liru-api` Router で書く。
  データはコントローラの API から mTLS で定期取得（15秒間隔）し、
  キャッシュから返す。取得失敗時は前回の内容を `stale` として出し続ける。
  静的ファイルの配信だけはホスト側の薄い HTTP アダプタが担う
  （liru-transport の HTTP アダプタは本文を JSON に固定するため）。
- フロントエンド（`front/`）:
  @liru/runtime の正式 API で書いた TS アプリ。`npm run build` で
  `front/dist/`（index.html / main.js / theme.css）を作る。
- 待ち受けは Tailscale インターフェースの IP のみで、外部には公開しない。
  配色は基盤の既定（黒基調＋水色＋ピンク）。

本体ワークスペースと分けた単独ワークスペースにしている理由は
`Cargo.toml` の冒頭コメント参照。

## 証明書

ビューはコントローラ API のクライアントとして、専用の証明書
（CN `cluster-view`）を持つ。読み取り専用の想定で、配置操作の権限はない
（配置 API はコントローラ自身の証明書だけを受け付けるため）。

1. `liru-cluster-view init --config /etc/liru-cluster/view.toml`
   で鍵と CSR を作る。
2. コントローラ側で署名する:
   `liru-cluster-controller issue --config /etc/liru-cluster/controller.toml --name cluster-view --ip <ノードの Tailscale IP> --csr /var/lib/liru-cluster-view/view.csr --out /var/lib/liru-cluster-view/view.crt`
3. CA 証明書を `/var/lib/liru-cluster-view/ca.crt` へ配置する。
4. `liru-cluster-view serve --config /etc/liru-cluster/view.toml` で起動する
   （systemd ユニットは `deploy/liru-cluster-view.service`）。

## ビルド

```sh
cargo build --release          # バックエンド（このディレクトリ）
cd front && npm install && npm run build   # フロントエンド
```
