import type { Grade, Level, PingResult } from "../api/types";
import { lang } from "../i18n";

// The user's color scale (green → red), shared with the Android app.
export const levelColors: Record<Level, string> = {
  0: "#34D399",
  1: "#A3E635",
  2: "#FACC15",
  3: "#FB923C",
  4: "#F87171",
};

export const levelNames: Record<"fa" | "en", string[]> = {
  fa: ["عالی", "خوب", "قابل قبول", "ضعیف", "بد"],
  en: ["Excellent", "Good", "OK", "Weak", "Bad"],
};

export function levelName(l: Level): string {
  return levelNames[lang()][l];
}

/** Scales, mirroring internal/monitor (upper bounds of levels 0..3). */
export const scales = {
  ping: [10, 20, 30, 40], // ms to router, Iran and the VPN server
  remotePing: [60, 100, 150, 200], // ms through the VPN and to game servers
  jitter: [2, 5, 10, 20],
  loss: [0.001, 1, 3, 5],
};

/** Same rules as monitor.Scale.Level: < b0, < b1, < b2, <= b3, else red. */
export function levelOf(v: number, bounds: number[]): Level {
  if (v < bounds[0]) return 0;
  if (v < bounds[1]) return 1;
  if (v < bounds[2]) return 2;
  if (v <= bounds[3]) return 3;
  return 4;
}

export const gradeLevel: Record<Grade, Level | null> = {
  excellent: 0,
  good: 1,
  fair: 2,
  poor: 4,
  unreachable: null,
};

export function gradeColor(g?: Grade): string {
  if (!g) return "var(--ink-3)";
  const l = gradeLevel[g];
  return l === null ? "var(--ink-3)" : levelColors[l];
}

/** Same order as gameping.Better: answered first, then score, jitter, loss. */
export function better(a: PingResult, b: PingResult): number {
  if (a.ok !== b.ok) return a.ok ? -1 : 1;
  if (!a.ok) return 0;
  return a.score - b.score || a.jitterMs - b.jitterMs || a.lossPct - b.lossPct;
}
