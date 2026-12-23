import { digits, lang, t } from "../i18n";

const units = {
  fa: ["بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت"],
  en: ["B", "KB", "MB", "GB", "TB"],
};
const rateUnits = {
  fa: ["بیت", "کیلوبیت", "مگابیت", "گیگابیت"],
  en: ["bps", "Kbps", "Mbps", "Gbps"],
};

function scaled(v: number, base: number, names: string[]): [string, string] {
  let i = 0;
  while (v >= base && i < names.length - 1) {
    v /= base;
    i++;
  }
  const n = i === 0 ? Math.round(v).toString() : v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2);
  return [digits(n.replace(/\.0+$/, "").replace(/(\.\d*?)0+$/, "$1")), names[i]];
}

/** Reads a number typed with English, Persian or Arabic digits (NaN: none). */
export function parseNumber(s: string): number {
  const v = asciiDigits(s).replace(/[٫,،/]/g, ".").trim();
  return /^\d+(\.\d*)?$|^\.\d+$/.test(v) ? Number(v) : NaN;
}

export function asciiDigits(s: string): string {
  return s.replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x6f0)).replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x660));
}

/** Splits typed IP addresses; null when one of them is not an address. */
export function parseIPs(s: string): string[] | null {
  const list = asciiDigits(s)
    .split(/[\s,،;]+/)
    .filter(Boolean);
  return list.every(isIP) ? list : null;
}

function isIP(s: string): boolean {
  if (!s.includes(":")) {
    const parts = s.split(".");
    return parts.length === 4 && parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
  }
  const halves = s.split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h ? h.split(":") : []));
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  return halves.length === 2 ? groups.length < 8 : groups.length === 8;
}

/** One unit for a whole chart axis: values are divided by div. */
export function axisUnit(max: number, kind: "bytes" | "rate"): { div: number; unit: string } {
  const names = kind === "bytes" ? units[lang()] : rateUnits[lang()];
  const base = kind === "bytes" ? 1024 : 1000;
  let v = kind === "rate" ? max * 8 : max;
  let div = kind === "rate" ? 1 / 8 : 1;
  let i = 0;
  while (v >= base && i < names.length - 1) {
    v /= base;
    div *= base;
    i++;
  }
  return { div, unit: kind === "rate" && lang() === "fa" ? `${names[i]}/ثانیه` : names[i] };
}

/** Axis tick: at most one decimal, Persian digits. */
export function tick(v: number): string {
  return digits(Math.abs(v) >= 10 || Number.isInteger(v) ? Math.round(v) : Math.round(v * 10) / 10);
}

/** 1536 → "1.5 KB" (data volume, powers of 1024). */
export function bytes(v: number): string {
  const [n, u] = scaled(Math.max(0, v || 0), 1024, units[lang()]);
  return `${n} ${u}`;
}

export function bytesParts(v: number): [string, string] {
  return scaled(Math.max(0, v || 0), 1024, units[lang()]);
}

/** Bytes per second → "12.4 Mbps" (bits, like speed tests). */
export function rate(bytesPerSec: number): string {
  const [n, u] = rateParts(bytesPerSec);
  return `${n} ${u}`;
}

export function rateParts(bytesPerSec: number): [string, string] {
  const names = rateUnits[lang()];
  const [n, u] = scaled(Math.max(0, (bytesPerSec || 0) * 8), 1000, names);
  return [n, lang() === "fa" ? `${u}/ثانیه` : u.replace("bps", "bps")];
}

export function ms(v: number | undefined): string {
  if (v === undefined || v === null || !isFinite(v)) return "–";
  return digits(v >= 100 ? Math.round(v) : Math.round(v * 10) / 10);
}

export function pct(v: number): string {
  const r = v >= 10 ? Math.round(v) : Math.round(v * 10) / 10;
  return lang() === "fa" ? `٪${digits(r)}` : `${r}%`;
}

export function duration(sinceIso?: string, now = Date.now()): string {
  if (!sinceIso) return "–";
  const s = Math.max(0, Math.floor((now - new Date(sinceIso).getTime()) / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const pad = (n: number) => n.toString().padStart(2, "0");
  return digits(h > 0 ? `${h}:${pad(m)}:${pad(sec)}` : `${pad(m)}:${pad(sec)}`);
}

export function ago(iso?: string, now = Date.now()): string {
  if (!iso) return t("common.never");
  const s = Math.floor((now - new Date(iso).getTime()) / 1000);
  if (s < 60) return t("common.justNow");
  if (s < 3600) return t("common.minutesAgo", { n: Math.floor(s / 60) });
  if (s < 86400) return t("common.hoursAgo", { n: Math.floor(s / 3600) });
  return t("common.daysAgo", { n: Math.floor(s / 86400) });
}

/** Time label for chart axes. */
export function timeLabel(unix: number, range: string): string {
  const d = new Date(unix * 1000);
  const locale = lang() === "fa" ? "fa-IR" : "en-GB";
  switch (range) {
    case "1h":
    case "24h":
      return d.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
    case "7d":
      return d.toLocaleDateString(locale, { weekday: "short", hour: "2-digit" });
    case "30d":
      return d.toLocaleDateString(locale, { month: "short", day: "numeric" });
    default:
      return d.toLocaleDateString(locale, { year: "numeric", month: "short" });
  }
}
