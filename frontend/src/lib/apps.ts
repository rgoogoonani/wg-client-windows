import type { AppRule } from "../api/types";

export const ruleKey = (r: AppRule) => `${r.kind}:${r.value.toLowerCase()}`;

export function baseName(path: string) {
  return path.split(/[\\/]/).pop() ?? path;
}

/** Whether the rules already select a program or folder, also through a
 * preset (by file name) or a folder it is in. */
export function isChosen(rules: AppRule[], app: AppRule): boolean {
  const path = app.value.toLowerCase();
  return rules.some((r) => {
    const v = r.value.toLowerCase();
    if (r.kind === "name") return app.kind !== "folder" && baseName(path) === v;
    if (r.kind === "folder") return `${path}\\`.startsWith(`${v.replace(/\\+$/, "")}\\`);
    return r.kind === app.kind && path === v;
  });
}
