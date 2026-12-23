import { en, type MessageKey } from "./en";
import { fa } from "./fa";

export type Lang = "fa" | "en";
export type { MessageKey };

const dicts: Record<Lang, Record<MessageKey, string>> = { fa, en };

let current: Lang = "fa";
export function setLang(l: Lang) {
  current = l;
  if (typeof document === "undefined") return;
  document.documentElement.lang = l;
  document.documentElement.dir = l === "fa" ? "rtl" : "ltr";
}
export function lang(): Lang {
  return current;
}

const faDigits = "۰۱۲۳۴۵۶۷۸۹";
/** Converts ASCII digits (and the decimal point) to Persian in fa mode. */
export function digits(s: string | number): string {
  const str = String(s);
  if (current !== "fa") return str;
  return str.replace(/[0-9]/g, (d) => faDigits[Number(d)]).replace(/(\d|[۰-۹])\.(?=[0-9۰-۹])/g, "$1٫");
}

/** Version numbers keep their dots: 1.0.2 is not a decimal number. */
export function version(v: string): string {
  return current === "fa" ? v.replace(/[0-9]/g, (d) => faDigits[Number(d)]) : v;
}

/**
 * Keeps a name's own reading direction inside text of another one:
 * "7-Zip" would read "Zip-7" in a Persian line.
 */
export function isolate(name: string): string {
  return name && `\u2068${name}\u2069`;
}

export function t(key: MessageKey, vars?: Record<string, string | number>): string {
  let s = dicts[current][key] ?? en[key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      s = s.split(`{${k}}`).join(typeof v === "number" ? digits(v) : isolate(v));
    }
  }
  return s;
}

/** Codes that tell the user what to fix (others mean "no answer"). */
const actionable = new Set(["auth_failed", "credentials_required", "openvpn_missing", "driver_missing", "adapter_in_use", "config_invalid", "tls_failed"]);

/** Explains why a config could not be tested, when the user can act on it. */
export function problemText(code?: string): string | undefined {
  return code && actionable.has(code) ? errorText(code) : undefined;
}

/** Translates a stable error code from the service. */
export function errorText(code?: string, fallback?: string): string {
  if (!code) return fallback ?? t("err.unknown");
  const key = `err.${code}` as MessageKey;
  if (key in en) return t(key);
  return fallback || t("err.unknown");
}

/** Localized text from data files ({en, fa}). */
export function local(text?: { en: string; fa?: string }): string {
  if (!text) return "";
  return current === "fa" && text.fa ? text.fa : text.en;
}
