import { useEffect, useState } from "react";
import { Alert, Tag } from "antd";

export type Row = Record<string, any>;
export const headers = {
  "Content-Type": "application/json",
  "X-Workbench": "1",
};
export async function api(path: string, options: RequestInit = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...headers, ...(options.headers || {}) },
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok)
    throw new Error(
      typeof data.detail === "string"
        ? data.detail
        : JSON.stringify(data.detail),
    );
  return data;
}
export const post = (path: string, data: unknown) =>
  api(path, { method: "POST", body: JSON.stringify(data) });
export function useApi<T>(path: string, initial: T) {
  const [value, setValue] = useState<T>(initial),
    [error, setError] = useState(""),
    [loading, setLoading] = useState(true);
  const reload = () => {
    setError("");
    return api(path)
      .then(setValue)
      .catch((e) => setError(e.message));
  };
  useEffect(() => {
    let active = true;
    setLoading(true);
    api(path)
      .then((x) => {
        if (active) setValue(x);
      })
      .catch((e) => {
        if (active) setError(e.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [path]);
  return { value, error, reload, loading };
}
export const stateLabels: Row = {
  queued: "等待执行",
  running: "执行中",
  completed: "已完成",
  failed: "失败",
  cancelled: "已取消",
  cancelling: "取消中",
  interrupted: "已中断",
  passed: "验证通过",
  unknown: "未知",
  not_run: "未运行",
  // runtime evidence tiers as the case records name them
  reproduced_real_library: "真库复现",
  reproduced_rebuilt_library: "重建库复现",
  reproduced_equivalent: "等价复现",
  source_verified: "源码级",
  library_level_reproduced: "库级复现",
  real_library_reproduction_confirmed: "真库复现",
  // branch verdicts
  affected: "受影响",
  not_affected: "不受影响",
  fixed: "已修复",
  needs_verification: "待验证",
  rejected_candidate: "拒绝候选",
  approved_for_verification: "可进入验证",
  not_established: "未建立",
  imported_unverified: "导入，未核验",
};
export function Status({
  value = "unknown",
  className,
}: {
  value?: string;
  className?: string;
}) {
  const color: Row = {
    completed: "green",
    passed: "green",
    running: "blue",
    queued: "gold",
    failed: "red",
    interrupted: "red",
    reproduced_real_library: "cyan",
    reproduced_rebuilt_library: "cyan",
    reproduced_equivalent: "geekblue",
    source_verified: "default",
    library_level_reproduced: "cyan",
    real_library_reproduction_confirmed: "cyan",
    affected: "red",
    not_affected: "green",
    fixed: "green",
    rejected_candidate: "red",
    approved_for_verification: "blue",
  };
  return (
    <Tag className={`status-tag ${className || ""}`} color={color[value]}>
      {stateLabels[value] || value}
    </Tag>
  );
}
export function ErrorBox({ error }: { error?: string }) {
  return error ? (
    <Alert className="error-box" type="error" showIcon title={error} />
  ) : null;
}
// task kinds as the API names them
export const kindLabels: Row = {
  scan: "扫描",
  cjson: "隔离验证",
  model: "模型分析",
};
// A scan keeps every result from its own threshold; the candidate list, the
// totals and the charts start from here. The scanner scores from a base of 50,
// so 60 means its evidence terms (a known-null source, an FFI entry, repeated
// derefs) outweigh the penalties.
export const DEFAULT_MIN_CONFIDENCE = 60;
// how many of one scan's candidates reach a confidence floor; undefined before
// the server has counted them
export function candidatesAtLeast(task: Row, floor = DEFAULT_MIN_CONFIDENCE) {
  const counts = task.confidence_counts as Record<string, number> | undefined;
  if (!counts) return undefined;
  return Object.entries(counts).reduce(
    (n, [value, count]) => (Number(value) >= floor ? n + count : n),
    0,
  );
}
// scanner families, as ohvul.autopilot documents them
const ruleNames: Row = {
  P1: "数组头/长度不匹配",
  P2: "截断",
  P3: "嵌套指针",
  P4: "无界拷贝",
  P5: "栈缓冲区",
  P6: "空指针解引用",
  P7: "分配溢出",
  P8: "释放后使用 / 双重释放",
  P8X: "跨函数 UAF",
  P9: "格式化字符串",
  P10: "权限检查缺失",
  P11: "TOCTOU / 逻辑缺陷",
};
const ruleFamilies = Object.keys(ruleNames).sort((a, b) => b.length - a.length);
// "P6_null_deref" -> "P6_null_deref · 空指针解引用"; with familyOnly the id is reduced
// to its family code, for lists that name whole layers ("P8X_cross_uaf" -> "P8X · …")
export function ruleName(id: string, familyOnly = false) {
  const family = ruleFamilies.find((k) => id.startsWith(k));
  return family ? `${familyOnly ? family : id} · ${ruleNames[family]}` : id;
}
export function route(page: string, params: Row = {}) {
  location.hash =
    page +
    (Object.keys(params).length
      ? "?" + new URLSearchParams(params).toString()
      : "");
}
export function query(name: string) {
  return new URLSearchParams(location.hash.split("?")[1] || "").get(name);
}
export async function downloadReport(body: Row) {
  const r = await fetch("/api/reports", {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error((await r.json()).detail);
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = `wildtrace-report.${body.format === "markdown" ? "md" : body.format}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
