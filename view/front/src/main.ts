// main.ts — Liru Cluster クラスタビューのフロント。
// 「見るだけ」の最小画面：ノード一覧（状態・CPU・メモリ・ディスク）と
// コンテナ一覧（配置・状態）とボリューム一覧（所在・同期状態・使用量・プール合算）を、
// バックエンドの /api/nodes / /api/containers / /api/volumes から
// 定期取得して描く。操作系は持たない。
import { createWebApp, webRef, type WebComponentDefinition, type WebRef, type WebVNode } from "@liru/runtime";
import { el, list, t, when } from "./h.js";

/** コントローラ台帳のノード 1 件（バックエンド API の形に合わせる）。 */
type NodeRecord = {
  id: number;
  name: string;
  tailscale_ip: string;
  role: string;
  docker_version: string | null;
  cpu_cores: number | null;
  mem_bytes: number | null;
  disk_total_bytes: number | null;
  disk_free_bytes: number | null;
  status: string;
  last_seen_at: string | null;
  agent_port: number;
};

/** コントローラ台帳のコンテナ 1 件。 */
type ContainerRecord = {
  id: number;
  node_name: string;
  name: string;
  image: string;
  state: string;
  docker_id: string | null;
};

/** シャードボリュームの同期状態の集計（台帳の shards 表から導出）。 */
type ShardSyncSummary = {
  total: number;
  synced: number;
  pending: number;
  none: number;
  /** synced / pending / none / unknown（未報告）。 */
  overall: string;
};

/** シャードボリュームのノード別分布（台帳の shards 表から導出）。 */
type ShardNodeDistribution = {
  node_name: string;
  /** primary / replica。 */
  role: string;
  chunks: number;
  /** そのノードに置かれている実体の合計（バイト、暗号化済み）。 */
  bytes: number;
};

/** シャードボリュームの dirty 状態（ライトバックジャーナルの未反映分）。 */
type ShardDirtyState = {
  manifest_dirty: boolean;
  last_persist_unix: number | null;
  dirty_chunks: number;
  dirty_bytes: number;
  oldest_dirty_age_secs: number | null;
  last_flush_unix: number | null;
};

/** コントローラ台帳のボリューム 1 件（フェーズ3）。 */
type VolumeRecord = {
  id: number;
  name: string;
  /** 実体の方式（local = LUKS 単純配置 / shard = シャード層）。旧応答では欠ける。 */
  kind?: string;
  size_bytes: number | null;
  /** 正本（実体）のあるノード名。 */
  node_name: string | null;
  /** 複製先ノード名（shard でミラーありの場合）。旧応答では欠ける。 */
  replica_node_name?: string | null;
  encryption_key_id: string | null;
  state: string;
  entity_state: string;
  usage_bytes: number | null;
  path: string | null;
  used_by: string[];
  /** 同期状態の集計（shard のみ。旧応答では欠ける）。 */
  shard_sync?: ShardSyncSummary | null;
  /** ノード別分布（shard のみ。旧応答では欠ける）。 */
  shard_distribution?: ShardNodeDistribution[] | null;
  /** dirty 状態（shard のみ。報告がまだ無い場合は欠ける）。 */
  shard_dirty?: ShardDirtyState | null;
};

/** バックエンドの取得状態。 */
type ViewStatus = {
  fetched_at: string | null;
  stale: boolean;
};

const nodes: WebRef<NodeRecord[]> = webRef<NodeRecord[]>([]);
const containers: WebRef<ContainerRecord[]> = webRef<ContainerRecord[]>([]);
const volumes: WebRef<VolumeRecord[]> = webRef<VolumeRecord[]>([]);
const status: WebRef<ViewStatus> = webRef<ViewStatus>({ fetched_at: null, stale: true });
const loadError: WebRef<string> = webRef("");

/** バイト数を GiB 表記にする。 */
function fmtBytes(bytes: number | null): string {
  if (bytes == null) return "—";
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

/** バイト数を、大きさに合わせて単位を切り替えて表記する（分布セル用）。 */
function fmtBytesFine(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

/** RFC 3339 の時刻をローカル表記にする。 */
function fmtTime(iso: string | null): string {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString("ja-JP");
}

/** バックエンドから最新の一覧を取り直す。 */
async function refresh(): Promise<void> {
  try {
    const [nodesRes, containersRes, volumesRes, statusRes] = await Promise.all([
      fetch("/api/nodes"),
      fetch("/api/containers"),
      fetch("/api/volumes"),
      fetch("/api/status"),
    ]);
    if (!nodesRes.ok || !containersRes.ok || !volumesRes.ok) {
      throw new Error(
        `API が ${nodesRes.status} / ${containersRes.status} / ${volumesRes.status} を返しました`,
      );
    }
    nodes.value = (await nodesRes.json()) as NodeRecord[];
    containers.value = (await containersRes.json()) as ContainerRecord[];
    volumes.value = (await volumesRes.json()) as VolumeRecord[];
    if (statusRes.ok) status.value = (await statusRes.json()) as ViewStatus;
    loadError.value = "";
  } catch (err) {
    loadError.value = `取得に失敗しました: ${String(err)}`;
  }
}

/** ヘッダー：タイトルとプールの合算サマリ。 */
function header(): WebVNode {
  const all = nodes.value;
  const totalDisk = all.reduce((sum, n) => sum + (n.disk_total_bytes ?? 0), 0);
  const freeDisk = all.reduce((sum, n) => sum + (n.disk_free_bytes ?? 0), 0);
  const running = containers.value.filter((c) => c.state === "running").length;
  return el(
    "header",
    { class: "header" },
    el("h1", { class: "title" }, t("Liru Cluster")),
    el(
      "div",
      { class: "summary" },
      el("span", {}, t(`ノード ${all.length}`)),
      el("span", {}, t(`プール ${fmtBytes(totalDisk || null)}（空き ${fmtBytes(freeDisk || null)}）`)),
      el("span", {}, t(`コンテナ ${containers.value.length}（稼働 ${running}）`)),
      el("span", {}, t(`ボリューム ${volumes.value.length}`)),
      el("span", { class: "updated" }, t(`更新 ${fmtTime(status.value.fetched_at)}`)),
      when(status.value.stale, el("span", { class: "badge badge-stale" }, t("取得失敗・前回の内容"))),
    ),
    when(loadError.value !== "", el("p", { class: "error" }, t(loadError.value))),
  );
}

/** ノード 1 行。 */
function nodeRow(node: NodeRecord): WebVNode {
  const usedPct =
    node.disk_total_bytes && node.disk_free_bytes != null
      ? Math.round((1 - node.disk_free_bytes / node.disk_total_bytes) * 100)
      : null;
  return el(
    "tr",
    {},
    el(
      "td",
      {},
      el("span", { class: `dot dot-${node.status === "online" ? "online" : "offline"}` }),
      t(` ${node.name}`),
      when(node.role !== "worker", el("span", { class: "badge badge-role" }, t(node.role))),
      // 報告が一度も無い行は、証明書だけが発行された記録（例: ビューのクライアント）。
      // ノード実体ではないことが分かるよう印を付ける。
      when(node.last_seen_at == null, el("span", { class: "badge" }, t("証明書のみ"))),
    ),
    el("td", {}, t(node.status)),
    el("td", { class: "num" }, t(node.cpu_cores ?? "—")),
    el("td", { class: "num" }, t(fmtBytes(node.mem_bytes))),
    el(
      "td",
      {},
      el("div", { class: "disk" },
        el("span", {}, t(`空き ${fmtBytes(node.disk_free_bytes)} / ${fmtBytes(node.disk_total_bytes)}`)),
        when(
          usedPct != null,
          el("span", { class: "disk-bar" }, el("span", { class: "disk-fill", style: `width: ${usedPct}%` })),
        ),
      ),
    ),
    el("td", {}, t(node.docker_version ?? "—")),
    el("td", {}, t(fmtTime(node.last_seen_at))),
  );
}

/** ノード一覧の節。 */
function nodesSection(): WebVNode {
  return el(
    "section",
    { class: "panel" },
    el("h2", {}, t("ノード")),
    el(
      "div",
      { class: "table-wrap" },
      el(
        "table",
        {},
        el(
          "thead",
          {},
          el(
            "tr",
            {},
            el("th", {}, t("名前")),
            el("th", {}, t("状態")),
            el("th", { class: "num" }, t("CPU")),
            el("th", { class: "num" }, t("メモリ")),
            el("th", {}, t("ディスク")),
            el("th", {}, t("Docker")),
            el("th", {}, t("最終報告")),
          ),
        ),
        el("tbody", {}, list(nodes.value.map(nodeRow))),
      ),
    ),
    when(nodes.value.length === 0, el("p", { class: "empty" }, t("ノードがまだありません"))),
  );
}

/** コンテナ 1 行。 */
function containerRow(container: ContainerRecord): WebVNode {
  return el(
    "tr",
    {},
    el("td", {}, t(container.node_name)),
    el("td", {}, t(container.name)),
    el("td", {}, t(container.image)),
    el(
      "td",
      {},
      el(
        "span",
        { class: `badge ${container.state === "running" ? "badge-running" : "badge-stopped"}` },
        t(container.state),
      ),
    ),
  );
}

/** コンテナ一覧の節。 */
function containersSection(): WebVNode {
  return el(
    "section",
    { class: "panel" },
    el("h2", {}, t("コンテナ")),
    el(
      "div",
      { class: "table-wrap" },
      el(
        "table",
        {},
        el(
          "thead",
          {},
          el(
            "tr",
            {},
            el("th", {}, t("ノード")),
            el("th", {}, t("名前")),
            el("th", {}, t("イメージ")),
            el("th", {}, t("状態")),
          ),
        ),
        el("tbody", {}, list(containers.value.map(containerRow))),
      ),
    ),
    when(containers.value.length === 0, el("p", { class: "empty" }, t("コンテナはまだありません"))),
  );
}

/** ボリュームの所在セル：local は所在ノードのみ、shard は正本と複製先を出す。 */
function volumeLocationCell(volume: VolumeRecord): WebVNode {
  if (volume.kind === "shard") {
    return el(
      "td",
      {},
      el("div", {}, t(`正本 ${volume.node_name ?? "—"}`)),
      el(
        "div",
        { class: "loc-sub" },
        t(`複製 ${volume.replica_node_name ?? "なし"}`),
      ),
    );
  }
  // local 方式（旧応答で kind が欠ける場合も含む）は所在ノードをそのまま出す。
  return el("td", {}, t(volume.node_name ?? "—"));
}

/** ボリュームの同期セル：shard のみ。状態が取れない場合は「不明」と正直に出す。 */
function volumeSyncCell(volume: VolumeRecord): WebVNode {
  if (volume.kind !== "shard") {
    return el("td", {}, t("—"));
  }
  const summary = volume.shard_sync;
  if (!summary || summary.total === 0) {
    // 集計が無い（旧コントローラ）か、主ノードの報告がまだ無い。
    return el("td", {}, el("span", { class: "badge badge-stopped" }, t("不明")));
  }
  const badgeClass =
    summary.overall === "synced"
      ? "badge badge-running"
      : summary.overall === "pending"
        ? "badge badge-stale"
        : "badge badge-stopped";
  const children: (WebVNode | string)[] = [
    el("span", { class: badgeClass }, t(summary.overall)),
    t(` ${summary.synced}/${summary.total}`),
  ];
  // ライトバックの未反映分がある場合は、その旨も出す
  // （未反映分は「保存済み」ではないため、同期済み表示と分けて見せる）。
  const dirty = volume.shard_dirty;
  if (dirty && (dirty.dirty_chunks > 0 || dirty.manifest_dirty)) {
    const parts: string[] = [];
    if (dirty.dirty_chunks > 0) {
      parts.push(`未反映 ${dirty.dirty_chunks} チャンク · ${fmtBytesFine(dirty.dirty_bytes)}`);
    }
    if (dirty.manifest_dirty) {
      parts.push("マニフェスト未保存");
    }
    children.push(
      el("div", { class: "loc-sub" }, el("span", { class: "badge badge-stale" }, t(parts.join("／")))),
    );
  }
  return el("td", {}, ...children);
}

/**
 * ボリュームの分布セル：shard のみ。ノードごとに「何チャンク・何バイト
 * 置かれているか」を出す。正本は全件、複製は同期済み分だけを数える
 * （台帳側の集計規則）。分布が無い（旧コントローラ）場合は「不明」。
 */
function volumeDistributionCell(volume: VolumeRecord): WebVNode {
  if (volume.kind !== "shard") {
    return el("td", {}, t("—"));
  }
  const distribution = volume.shard_distribution;
  if (!distribution) {
    return el("td", {}, el("span", { class: "badge badge-stopped" }, t("不明")));
  }
  const lines = distribution.map((entry, i) => {
    const label =
      entry.role === "replica" ? `${entry.node_name}（同期済み）` : entry.node_name;
    return el(
      "div",
      i === 0 ? {} : { class: "loc-sub" },
      t(`${label} ${entry.chunks} チャンク · ${fmtBytesFine(entry.bytes)}`),
    );
  });
  return el("td", {}, ...lines);
}

/** ボリューム 1 行。 */
function volumeRow(volume: VolumeRecord): WebVNode {
  const usagePct =
    volume.size_bytes && volume.usage_bytes != null
      ? Math.min(100, Math.round((volume.usage_bytes / volume.size_bytes) * 100))
      : null;
  return el(
    "tr",
    {},
    el(
      "td",
      {},
      t(volume.name),
      when(
        volume.kind != null,
        el("span", { class: "badge" }, t(volume.kind as string)),
      ),
    ),
    volumeLocationCell(volume),
    volumeSyncCell(volume),
    volumeDistributionCell(volume),
    el("td", { class: "num" }, t(fmtBytes(volume.size_bytes))),
    el(
      "td",
      {},
      el(
        "div",
        { class: "disk" },
        el("span", {}, t(`使用 ${fmtBytes(volume.usage_bytes)}`)),
        when(
          usagePct != null,
          el("span", { class: "disk-bar" }, el("span", { class: "disk-fill", style: `width: ${usagePct}%` })),
        ),
      ),
    ),
    el(
      "td",
      {},
      el(
        "span",
        { class: `badge ${volume.entity_state === "open" ? "badge-running" : "badge-stopped"}` },
        t(volume.entity_state),
      ),
      t(` / ${volume.state}`),
    ),
    el("td", {}, t(volume.used_by.length > 0 ? volume.used_by.join(", ") : "—")),
  );
}

/** ボリューム一覧の節。プール合算（全ノード合算と割当・使用の合計）もここに出す。 */
function volumesSection(): WebVNode {
  const allNodes = nodes.value;
  const poolTotal = allNodes.reduce((sum, n) => sum + (n.disk_total_bytes ?? 0), 0);
  const poolFree = allNodes.reduce((sum, n) => sum + (n.disk_free_bytes ?? 0), 0);
  const allocTotal = volumes.value.reduce((sum, v) => sum + (v.size_bytes ?? 0), 0);
  const usedTotal = volumes.value.reduce((sum, v) => sum + (v.usage_bytes ?? 0), 0);
  return el(
    "section",
    { class: "panel" },
    el("h2", {}, t("ボリューム（ストレージプール）")),
    el(
      "p",
      { class: "summary" },
      el("span", {}, t(`プール合算 ${fmtBytes(poolTotal || null)}（空き ${fmtBytes(poolFree || null)}）`)),
      el("span", {}, t(`ボリューム割当 ${fmtBytes(allocTotal || null)}`)),
      el("span", {}, t(`使用量合計 ${fmtBytes(usedTotal || null)}`)),
    ),
    el(
      "div",
      { class: "table-wrap" },
      el(
        "table",
        {},
        el(
          "thead",
          {},
          el(
            "tr",
            {},
            el("th", {}, t("名前")),
            el("th", {}, t("所在")),
            el("th", {}, t("同期")),
            el("th", {}, t("分布")),
            el("th", { class: "num" }, t("容量")),
            el("th", {}, t("使用量")),
            el("th", {}, t("状態（実体 / 台帳）")),
            el("th", {}, t("使用者")),
          ),
        ),
        el("tbody", {}, list(volumes.value.map(volumeRow))),
      ),
    ),
    when(volumes.value.length === 0, el("p", { class: "empty" }, t("ボリュームはまだありません"))),
  );
}

/** 画面全体のルート部品。 */
export const appRoot: WebComponentDefinition = {
  render(): WebVNode {
    return el(
      "div",
      { class: "app" },
      header(),
      el("main", {}, nodesSection(), containersSection(), volumesSection()),
    );
  },
};

const target = document.getElementById("app");
if (!target) throw new Error("#app がありません");
createWebApp(appRoot, target);
void refresh();
setInterval(() => void refresh(), 15000);
