// Small display helpers. Everything here returns plain strings that React
// renders as text (escaped) — log content is never injected as HTML.

import type { TJsonValue } from "../api/types";

export function fmtNum(n: number): string {
  return new Intl.NumberFormat("en-US").format(n);
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** "2026-12-31T14:05:09.123Z" → "12-31 14:05:09Z" (compact, still UTC). */
export function fmtTime(iso: string | undefined): string {
  if (!iso) return "—";
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2})/.exec(iso);
  if (!m) return iso;
  return `${m[2]}-${m[3]} ${m[4]}Z`;
}

export function fmtRelative(iso: string, now: Date = new Date()): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  const s = Math.round((now.getTime() - t) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

/** Cell text for the rows grid: objects become compact JSON. */
export function cellText(v: TJsonValue | undefined): string {
  if (v === undefined || v === null) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}

export function pretty(v: unknown): string {
  return JSON.stringify(v, null, 2);
}

/** Tool names read better as words in the transcript. */
export function toolLabel(name: string | undefined): string {
  return (name ?? "tool").replace(/_/g, " ");
}
