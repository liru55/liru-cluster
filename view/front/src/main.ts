// main.ts — Liru Cluster クラスタビューのフロント。
// 「見るだけ」の最小画面：ノード一覧（状態・CPU・メモリ・ディスク）と
// コンテナ一覧（配置・状態）を、バックエンドの /api/nodes /
// /api/containers から定期取得して描く。操作系は持たない。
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

/** バックエンドの取得状態。 */
type ViewStatus = {
  fetched_at: string | null;
  stale: boolean;
};

const nodes: WebRef<NodeRecord[]> = webRef<NodeRecord[]>([]);
const containers: WebRef<ContainerRecord[]> = webRef<ContainerRecord[]>([]);
const status: WebRef<ViewStatus> = webRef<ViewStatus>({ fetched_at: null, stale: true });
const loadError: WebRef<string> = webRef("");

/** バイト数を GiB 表記にする。 */
function fmtBytes(bytes: number | null): string {
  if (bytes == null) return "—";
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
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
    const [nodesRes, containersRes, statusRes] = await Promise.all([
      fetch("/api/nodes"),
      fetch("/api/containers"),
      fetch("/api/status"),
    ]);
    if (!nodesRes.ok || !containersRes.ok) {
      throw new Error(`API が ${nodesRes.status} / ${containersRes.status} を返しました`);
    }
    nodes.value = (await nodesRes.json()) as NodeRecord[];
    containers.value = (await containersRes.json()) as ContainerRecord[];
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

/** 画面全体のルート部品。 */
export const appRoot: WebComponentDefinition = {
  render(): WebVNode {
    return el("div", { class: "app" }, header(), el("main", {}, nodesSection(), containersSection()));
  },
};

const target = document.getElementById("app");
if (!target) throw new Error("#app がありません");
createWebApp(appRoot, target);
void refresh();
setInterval(() => void refresh(), 15000);
