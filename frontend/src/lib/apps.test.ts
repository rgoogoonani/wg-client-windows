import { describe, expect, it } from "vitest";
import type { AppRule } from "../api/types";
import { isChosen } from "./apps";

describe("isChosen", () => {
  const telegram: AppRule = { kind: "exe", value: "C:\\Users\\r\\Telegram Desktop\\Telegram.exe" };
  it("knows a program by its path, its file name or its folder", () => {
    expect(isChosen([], telegram)).toBe(false);
    expect(isChosen([{ kind: "exe", value: telegram.value.toUpperCase() }], telegram)).toBe(true);
    expect(isChosen([{ kind: "name", value: "telegram.exe", preset: "telegram" }], telegram)).toBe(true);
    expect(isChosen([{ kind: "folder", value: "c:\\users\\r\\telegram desktop\\" }], telegram)).toBe(true);
  });
  it("does not mix up similar names", () => {
    expect(isChosen([{ kind: "exe", value: "D:\\Telegram.exe" }], telegram)).toBe(false);
    expect(isChosen([{ kind: "name", value: "gram.exe" }], telegram)).toBe(false);
    expect(isChosen([{ kind: "folder", value: "C:\\Users\\r\\Tele" }], telegram)).toBe(false);
    expect(isChosen([{ kind: "name", value: "Games" }], { kind: "folder", value: "D:\\Games" })).toBe(false);
  });
});
