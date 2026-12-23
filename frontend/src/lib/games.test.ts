import { describe, expect, it } from "vitest";
import type { Game } from "../api/types";
import { gameOfRule } from "./games";

const game = (id: string, en: string, exe?: string): Game => ({ id, name: { en }, platforms: ["windows"], regions: [], processes: exe ? { windows: [exe] } : undefined });
const games = [
  game("cs2", "Counter-Strike 2", "cs2.exe"),
  game("pubg-battlegrounds", "PUBG: Battlegrounds", "TslGame.exe"),
  game("call-of-duty", "Call of Duty / Warzone", "cod.exe"),
  game("rainbow-six-siege", "Rainbow Six Siege"),
];

describe("gameOfRule", () => {
  it("knows programs by their file and games by their name", () => {
    const id = (kind: "exe" | "folder" | "name", value: string, label?: string) => gameOfRule(games, { kind, value, label })?.id;
    expect(id("exe", "D:\\Steam\\steamapps\\common\\x\\CS2.exe", "cs2")).toBe("cs2");
    expect(id("name", "tslgame.exe")).toBe("pubg-battlegrounds");
    expect(id("folder", "D:\\Games\\Counter-Strike Global Offensive", "Counter-Strike 2")).toBe("cs2");
    expect(id("folder", "D:\\Games\\PUBG", "PUBG: BATTLEGROUNDS")).toBe("pubg-battlegrounds");
    expect(id("folder", "D:\\Games\\cod", "Call of Duty®")).toBe("call-of-duty");
    expect(id("folder", "D:\\Games\\R6", "Tom Clancy's Rainbow Six® Siege X")).toBe("rainbow-six-siege");
    expect(id("folder", "D:\\Games\\Other", "Other Game")).toBeUndefined();
    expect(id("folder", "D:\\Games\\Other")).toBeUndefined();
  });
});
