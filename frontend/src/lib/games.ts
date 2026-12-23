import type { AppRule, Game } from "../api/types";

const fileName = (path: string) => (path.split(/[\\/]/).pop() ?? path).toLowerCase();
/** "Apex Legends™" and "Apex Legends" are the same game. */
const plain = (name: string) => name.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");

/** Finds the listed game a picked program or game folder belongs to. */
export function gameOfRule(games: Game[], rule: AppRule): Game | undefined {
  if (rule.kind !== "folder") {
    const exe = fileName(rule.value);
    const byExe = games.find((g) => g.processes?.windows?.some((p) => p.toLowerCase() === exe));
    if (byExe) return byExe;
  }
  const label = plain(rule.label ?? "");
  if (!label) return undefined;
  return (
    games.find((g) => plain(g.name.en) === label || plain(g.id) === label) ??
    // Shops add editions and subtitles: "PUBG: BATTLEGROUNDS", "Dota 2 Test".
    games.filter((g) => plain(g.name.en).length >= 5 && label.includes(plain(g.name.en))).sort((a, b) => b.name.en.length - a.name.en.length)[0]
  );
}
