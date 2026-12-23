import { isolate, type Lang } from "../i18n";

/** One piece of release notes, ready to show. */
export interface NoteBlock {
  kind: "heading" | "item" | "text";
  text: string;
}

const persian = /[\u0600-\u06ff]/;

/** Drops marks that would show as signs (bold, code, links) and keeps names such as 7-Zip in order. */
function plain(s: string): string {
  const text = s
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\*\*|__|[`\u2066-\u2069]/g, "")
    .trim();
  if (!persian.test(text)) return text;
  return text.replace(/[0-9A-Za-z][\w.+/-]*(?: [\w.+/-]*[0-9A-Za-z])*/g, (name) => (/[A-Za-z]/.test(name) ? isolate(name) : name));
}

/**
 * Picks what is new from the notes of a release. They hold the Persian text,
 * a line "---" and the English one; around the news they tell how to
 * download the setup, its hash and the licenses, which an update needs not.
 */
export function releaseNotes(markdown: string, lang: Lang): NoteBlock[] {
  const parts = markdown.replace(/\r/g, "").split(/^-{3,}\s*$/m);
  const part = parts.find((p) => persian.test(p) === (lang === "fa")) ?? parts[0];
  const out: NoteBlock[] = [];
  for (const raw of part.split("\n")) {
    const line = raw.trim();
    if (!line || /^#{1,2}\s/.test(line) || /^#+\s*English\s*$/i.test(line)) continue;
    if (/-setup\.exe|^SHA-256|^\*\*Licenses/i.test(line)) continue;
    const heading = /^#+\s+(.*)$/.exec(line);
    const item = /^[-*•]\s+(.*)$/.exec(line);
    out.push(heading ? { kind: "heading", text: plain(heading[1]) } : item ? { kind: "item", text: plain(item[1]) } : { kind: "text", text: plain(line) });
  }
  return out;
}
