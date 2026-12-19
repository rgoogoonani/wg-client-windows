import { describe, expect, it } from "vitest";
import type { PingResult } from "../api/types";
import { better, gradeColor, levelColors, levelOf, scales } from "./levels";

describe("levelOf", () => {
  // The user's scale for ping to the VPN server: <10 green ... >40 red.
  it.each([
    [0, 0],
    [9.9, 0],
    [10, 1],
    [19.9, 1],
    [20, 2],
    [29.9, 2],
    [30, 3],
    [40, 3],
    [40.1, 4],
    [500, 4],
  ])("ping %s ms → level %s", (v, want) => {
    expect(levelOf(v, scales.ping)).toBe(want);
  });

  it("treats any loss as at least level 1", () => {
    expect(levelOf(0, scales.loss)).toBe(0);
    expect(levelOf(0.5, scales.loss)).toBe(1);
    expect(levelOf(5, scales.loss)).toBe(3);
    expect(levelOf(5.1, scales.loss)).toBe(4);
  });

  it("uses the remote scale for game servers", () => {
    expect(levelOf(59, scales.remotePing)).toBe(0);
    expect(levelOf(200, scales.remotePing)).toBe(3);
    expect(levelOf(201, scales.remotePing)).toBe(4);
  });
});

describe("colors", () => {
  it("matches the colors the user chose", () => {
    expect(Object.values(levelColors)).toEqual(["#34D399", "#A3E635", "#FACC15", "#FB923C", "#F87171"]);
  });
  it("greys out unreachable results", () => {
    expect(gradeColor("unreachable")).toBe("var(--ink-3)");
    expect(gradeColor(undefined)).toBe("var(--ink-3)");
    expect(gradeColor("excellent")).toBe("#34D399");
    expect(gradeColor("poor")).toBe("#F87171");
  });
});

function r(p: Partial<PingResult>): PingResult {
  return { ok: true, ms: 0, jitterMs: 0, lossPct: 0, sent: 5, received: 5, score: 0, grade: "good", ...p };
}

describe("better", () => {
  it("puts answered results first, then lower score, jitter and loss", () => {
    const list = [
      r({ ok: false, score: 0 }),
      r({ score: 50, jitterMs: 3 }),
      r({ score: 50, jitterMs: 1, lossPct: 2 }),
      r({ score: 50, jitterMs: 1, lossPct: 0 }),
      r({ score: 20 }),
    ];
    const sorted = [...list].sort(better);
    expect(sorted.map((x) => [x.ok, x.score, x.jitterMs, x.lossPct])).toEqual([
      [true, 20, 0, 0],
      [true, 50, 1, 0],
      [true, 50, 1, 2],
      [true, 50, 3, 0],
      [false, 0, 0, 0],
    ]);
  });
});
