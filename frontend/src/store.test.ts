import { beforeEach, describe, expect, it } from "vitest";
import type { PingResult } from "./api/types";
import { DIRECT, getState, normalizeGames, onEvent, setState } from "./store";

const ok = (ms: number): PingResult => ({
  ok: true, ms, jitterMs: 1, lossPct: 0, sent: 5, received: 5, score: ms + 2, grade: "excellent",
});

beforeEach(() => {
  setState({
    gameTest: { running: false, total: 0, done: 0, entries: [] },
    regionTest: { running: false, items: [] },
    quality: {},
    probing: false,
  });
});

describe("game test events", () => {
  it("counts configs but not the without-VPN baseline", () => {
    onEvent({ type: "gametest", data: { state: "start", gameId: "pubgm", regionId: "me", ids: ["a", "b"] } });
    expect(getState().gameTest).toMatchObject({ running: true, total: 2, done: 0 });

    onEvent({ type: "gametest", data: { entry: { profileId: DIRECT, result: ok(80) } } });
    onEvent({ type: "gametest", data: { entry: { profileId: "a", result: ok(40) } } });
    expect(getState().gameTest.done).toBe(1);
    expect(getState().gameTest.entries).toHaveLength(2);

    const ranking = { gameId: "pubgm", regionId: "me", at: "", entries: [{ profileId: "a", result: ok(40) }] };
    onEvent({ type: "gametest", data: { state: "done", ranking } });
    expect(getState().gameTest).toMatchObject({ running: false, ranking });
    expect(getState().gameTest.entries).toEqual(ranking.entries);
  });

  it("stops on cancel or error", () => {
    onEvent({ type: "gametest", data: { state: "start", ids: ["a"] } });
    onEvent({ type: "gametest", data: { state: "cancelled" } });
    expect(getState().gameTest.running).toBe(false);
    onEvent({ type: "gametest", data: { state: "start", ids: ["a"] } });
    onEvent({ type: "gametest", data: { error: "busy" } });
    expect(getState().gameTest.running).toBe(false);
  });
});

describe("region finder events", () => {
  it("collects results and takes the final ranking", () => {
    onEvent({ type: "gameregions", data: { state: "start", gameId: "cs2", profileId: "a" } });
    onEvent({ type: "gameregions", data: { regionId: "eu", result: ok(60) } });
    onEvent({ type: "gameregions", data: { regionId: "me", result: ok(30) } });
    expect(getState().regionTest.items.map((i) => i.regionId)).toEqual(["eu", "me"]);
    const ranking = [
      { regionId: "me", result: ok(30) },
      { regionId: "eu", result: ok(60) },
    ];
    onEvent({ type: "gameregions", data: { state: "done", ranking } });
    expect(getState().regionTest).toMatchObject({ running: false, items: ranking });
  });
});

describe("probe events", () => {
  it("tracks probing and stores results per config", () => {
    onEvent({ type: "probe", data: { state: "start" } });
    expect(getState().probing).toBe(true);
    onEvent({ type: "probe", data: { id: "a", ok: true, grade: "good" } });
    expect(getState().quality.a).toMatchObject({ grade: "good" });
    onEvent({ type: "probe", data: { state: "done" } });
    expect(getState().probing).toBe(false);
  });
});

describe("normalizeGames", () => {
  it("turns Go nulls into empty lists", () => {
    const g = normalizeGames({
      updated: "",
      source: "bundled",
      games: [{ id: "x", platforms: null, regions: [{ id: "eu", targets: null }] } as never],
    });
    expect(g?.games[0].platforms).toEqual([]);
    expect(g?.games[0].regions[0].targets).toEqual([]);
    expect(normalizeGames({ updated: "", source: "", games: null as never })?.games).toEqual([]);
    expect(normalizeGames(null)).toBeNull();
  });
});
