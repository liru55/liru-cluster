// h.ts — @liru/runtime の VNode 生成を短く書くための薄いヘルパー。
// 正式 API（webElement / webText / webFragment）の呼び出しを包むだけで、
// 独自の描画意味論は持たない（他のフロントと同じヘルパー）。
import { webElement, webFragment, webText, type WebVNode, type WebVNodeChild, type WebVNodeProps } from "@liru/runtime";

export type Child = WebVNodeChild;

/** 要素を作る。props はそのまま属性になる（class は文字列で渡す）。 */
export function el(tag: string, props: WebVNodeProps, ...children: Child[]): WebVNode {
  return webElement(tag, props, children);
}

/** テキストノード。 */
export function t(value: string | number | null | undefined): WebVNode {
  return webText(value ?? "");
}

/** 条件が真のときだけ子を出す。 */
export function when(cond: boolean, ...children: Child[]): WebVNode {
  return cond ? webFragment(children) : webText("");
}

/** 配列をそのまま子として並べる。 */
export function list(children: Child[]): WebVNode {
  return webFragment(children);
}
