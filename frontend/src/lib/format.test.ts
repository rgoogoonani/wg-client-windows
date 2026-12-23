import { afterEach, describe, expect, it } from "vitest";
import { setLang } from "../i18n";
import { axisUnit, bytes, duration, ms, parseIPs, parseNumber, pct, rate, tick } from "./format";

afterEach(() => setLang("fa"));

describe("bytes and rates", () => {
  it("formats English units", () => {
    setLang("en");
    expect(bytes(0)).toBe("0 B");
    expect(bytes(1536)).toBe("1.5 KB");
    expect(bytes(5 * 1024 ** 3)).toBe("5 GB");
    expect(bytes(-3)).toBe("0 B");
    expect(rate(125_000)).toBe("1 Mbps");
    expect(rate(1_550_000)).toBe("12.4 Mbps");
  });

  it("formats Persian units and digits", () => {
    setLang("fa");
    expect(bytes(1536)).toBe("۱٫۵ کیلوبایت");
    expect(rate(125_000)).toBe("۱ مگابیت/ثانیه");
    expect(pct(2.34)).toBe("٪۲٫۳");
  });
});

describe("typed values", () => {
  it("reads numbers in any digits", () => {
    expect(parseNumber("50")).toBe(50);
    expect(parseNumber(" ۲٫۵ ")).toBe(2.5);
    expect(parseNumber("٣٠")).toBe(30);
    for (const bad of ["", "abc", "1.2.3", "-5"]) expect(parseNumber(bad)).toBeNaN();
  });

  it("accepts only real IP addresses", () => {
    expect(parseIPs("1.1.1.1، ۸.۸.۸.۸")).toEqual(["1.1.1.1", "8.8.8.8"]);
    expect(parseIPs("2606:4700:4700::1111 ::1")).toEqual(["2606:4700:4700::1111", "::1"]);
    expect(parseIPs("")).toEqual([]);
    for (const bad of ["999.1.1.1", "1.1.1", "dns.google", ":", "1::2::3", "1:2:3", "01.1.1.1"]) expect(parseIPs(bad), bad).toBeNull();
  });
});

describe("axisUnit", () => {
  it("picks one unit for the whole axis", () => {
    setLang("en");
    expect(axisUnit(500, "bytes")).toEqual({ div: 1, unit: "B" });
    expect(axisUnit(3 * 1024 ** 2, "bytes")).toEqual({ div: 1024 ** 2, unit: "MB" });
    // 2 MB/s = 16 Mbit/s: values are divided so the axis reads 16.
    const a = axisUnit(2_000_000, "rate");
    expect(a.unit).toBe("Mbps");
    expect(2_000_000 / a.div).toBeCloseTo(16);
  });

  it("writes Persian rate units per second", () => {
    setLang("fa");
    expect(axisUnit(2_000_000, "rate").unit).toBe("مگابیت/ثانیه");
  });
});

describe("numbers", () => {
  it("rounds ticks and latencies", () => {
    setLang("en");
    expect(tick(12.34)).toBe("12");
    expect(tick(1.25)).toBe("1.3");
    expect(tick(3)).toBe("3");
    expect(ms(undefined)).toBe("–");
    expect(ms(Infinity)).toBe("–");
    expect(ms(12.345)).toBe("12.3");
    expect(ms(123.6)).toBe("124");
  });

  it("formats durations", () => {
    setLang("en");
    const now = Date.parse("2026-12-19T12:00:00Z");
    expect(duration("2026-12-19T11:59:05Z", now)).toBe("00:55");
    expect(duration("2026-12-19T10:58:01Z", now)).toBe("1:01:59");
    expect(duration(undefined, now)).toBe("–");
  });
});
