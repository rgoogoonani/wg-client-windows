import { afterEach, describe, expect, it } from "vitest";
import { en } from "./en";
import { fa } from "./fa";
import { digits, errorText, isolate, local, problemText, setLang, t, version } from "./index";

afterEach(() => setLang("fa"));

const vars = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

describe("translations", () => {
  it("has a Persian text for every key", () => {
    for (const k of Object.keys(en) as (keyof typeof en)[]) {
      expect(fa[k], k).toBeTruthy();
    }
  });

  it("uses the same placeholders in both languages", () => {
    for (const k of Object.keys(en) as (keyof typeof en)[]) {
      expect(vars(fa[k]), k).toEqual(vars(en[k]));
    }
  });
});

describe("helpers", () => {
  it("converts digits only in Persian", () => {
    expect(digits("12.5 ms")).toBe("۱۲٫۵ ms");
    setLang("en");
    expect(digits("12.5 ms")).toBe("12.5 ms");
  });

  it("keeps the dots of versions", () => {
    expect(version("1.0.2-beta.10")).toBe("۱.۰.۲-beta.۱۰");
    setLang("en");
    expect(version("1.0.2")).toBe("1.0.2");
  });

  it("fills placeholders", () => {
    setLang("en");
    expect(t("settings.version", { v: "1.2.3" })).toContain("1.2.3");
  });

  it("keeps the direction of names", () => {
    expect(isolate("7-Zip")).toBe("\u20687-Zip\u2069");
    expect(isolate("")).toBe("");
    expect(t("configs.deleteConfirm", { name: "7-DE" })).toContain("\u20687-DE\u2069");
  });

  it("falls back for unknown error codes", () => {
    setLang("en");
    expect(errorText(undefined, "boom")).toBe("boom");
    expect(errorText("no-such-code", "boom")).toBe("boom");
    expect(errorText("no-such-code")).toBe(en["err.unknown"]);
  });

  it("explains only the test failures the user can fix", () => {
    setLang("en");
    expect(problemText("auth_failed")).toBe(en["err.auth_failed"]);
    expect(problemText("credentials_required")).toBe(en["err.credentials_required"]);
    expect(problemText("no_handshake")).toBeUndefined();
    expect(problemText(undefined)).toBeUndefined();
  });

  it("picks the localized data text", () => {
    expect(local({ en: "Europe", fa: "اروپا" })).toBe("اروپا");
    expect(local({ en: "Europe" })).toBe("Europe");
    setLang("en");
    expect(local({ en: "Europe", fa: "اروپا" })).toBe("Europe");
  });
});
