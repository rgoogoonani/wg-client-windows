import { useSyncExternalStore } from "react";
import { ApiError, call, inWails, subscribe } from "./api/transport";
import type {
  GameRanking,
  GamesInfo,
  ImportResult,
  MonitorSnapshot,
  PingResult,
  ProbeResult,
  Profile,
  ServiceEvent,
  Settings,
  SmartState,
  Status,
  UpdateInfo,
  UpdateState,
} from "./api/types";
import { errorText, setLang, t, version, type MessageKey } from "./i18n";

/** The profile id of measurements made without the VPN. */
export const DIRECT = "direct";

export type Page = "home" | "configs" | "games" | "monitor" | "usage" | "apps" | "settings";

export interface Toast {
  id: number;
  kind: "info" | "success" | "error";
  text: string;
}

export interface GameTestState {
  running: boolean;
  gameId?: string;
  regionId?: string;
  total: number;
  done: number;
  ranking?: GameRanking;
  entries: GameRanking["entries"];
}

export interface RegionTestState {
  running: boolean;
  gameId?: string;
  profileId?: string;
  error?: string;
  items: { regionId: string; result: PingResult }[];
}

export interface State {
  serviceUp: boolean | null; // null: not known yet
  info: { version?: string; [k: string]: unknown };
  status: Status;
  profiles: Profile[];
  settings: Settings | null;
  quality: Record<string, ProbeResult>;
  probing: boolean;
  games: GamesInfo | null;
  gameTest: GameTestState;
  regionTest: RegionTestState;
  monitor: MonitorSnapshot | null;
  smart: SmartState;
  update: UpdateInfo | null; // the newest release, once known
  updateState: UpdateState;
  updateLater: string; // the version the user put off until the next start
  page: Page;
  toasts: Toast[];
  speed: { t: number; rx: number; tx: number }[]; // last 60 s of rates
  dragging: boolean;
  autoGameTest: boolean; // start the game test when the Games page opens
  login: Profile | null; // waiting for a username and password (login dialog)
}

const initialStatus: Status = { state: "disconnected", rx: 0, tx: 0, rxRate: 0, txRate: 0, split: false, killSwitch: false };

let state: State = {
  serviceUp: null,
  info: {},
  status: initialStatus,
  profiles: [],
  settings: null,
  quality: {},
  probing: false,
  games: null,
  gameTest: { running: false, total: 0, done: 0, entries: [] },
  regionTest: { running: false, items: [] },
  monitor: null,
  smart: {},
  update: null,
  updateState: { phase: "" },
  updateLater: "",
  page: pageFromHash(),
  toasts: [],
  speed: [],
  dragging: false,
  autoGameTest: false,
  login: null,
};

function pageFromHash(): Page {
  const h = (typeof location !== "undefined" ? location.hash : "").replace(/^#\/?/, "");
  const pages: Page[] = ["home", "configs", "games", "monitor", "usage", "apps", "settings"];
  return (pages as string[]).includes(h) ? (h as Page) : "home";
}

const listeners = new Set<() => void>();
function emit() {
  for (const l of listeners) l();
}
export function setState(patch: Partial<State> | ((s: State) => Partial<State>)) {
  const p = typeof patch === "function" ? patch(state) : patch;
  state = { ...state, ...p };
  emit();
}
export function getState(): State {
  return state;
}
export function useStore<T>(sel: (s: State) => T): T {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => sel(state),
  );
}

// ---- toasts ----------------------------------------------------------------

let toastId = 0;
export function toast(text: string, kind: Toast["kind"] = "info", ms = 4500) {
  const id = ++toastId;
  // The same message again replaces the old one instead of stacking.
  setState((s) => ({ toasts: [...s.toasts.filter((x) => x.text !== text), { id, kind, text }] }));
  setTimeout(() => setState((s) => ({ toasts: s.toasts.filter((x) => x.id !== id) })), ms);
}

export function showError(e: unknown) {
  if (e instanceof ApiError) toast(errorText(e.code, e.message), "error", 6500);
  else toast(t("err.unknown"), "error");
}

/** Calls the service and shows failures as a toast. */
export async function act<T>(method: string, params?: unknown): Promise<T | undefined> {
  try {
    return await call<T>(method, params);
  } catch (e) {
    showError(e);
    return undefined;
  }
}

/** Opens a page in the user's browser. */
export function openURL(url: string) {
  if (inWails) act("ui.openURL", { url });
  else window.open(url, "_blank", "noopener");
}

/** Downloads the newest version and starts its setup, which restarts the app. */
export const installUpdate = () => act("ui.installUpdate");

// ---- navigation ------------------------------------------------------------

export function go(page: Page) {
  if (location.hash !== `#/${page}`) history.replaceState(null, "", `#/${page}`);
  setState({ page });
}

// ---- data loading ----------------------------------------------------------

/** Opens the game test and starts it for the game chosen for gaming mode. */
export function findBestForGame() {
  setState({ autoGameTest: true });
  go("games");
}

export async function loadProfiles() {
  try {
    const profiles = await call<Profile[]>("profiles.list");
    setState({ profiles: (profiles ?? []).map((p) => ({ ...p, lastUsedAt: p.lastUsedAt?.startsWith("0001") ? undefined : p.lastUsedAt })) });
  } catch {
    /* service down: the banner explains */
  }
}

export async function loadSettings() {
  try {
    const settings = await call<Settings>("settings.get");
    applySettings(settings);
  } catch {
    /* ignore */
  }
}

/** Go encodes empty lists as null; the UI always gets arrays. */
function normalizeSettings(s: Settings): Settings {
  return { ...s, customDns: s.customDns ?? [], split: { ...s.split, apps: s.split?.apps ?? [] }, gaming: s.gaming ?? { includeDiscord: true, pauseBackground: true, quietNotifications: true } };
}

export function normalizeGames(g: GamesInfo | null): GamesInfo | null {
  if (!g) return g;
  return { ...g, games: (g.games ?? []).map((x) => ({ ...x, platforms: x.platforms ?? [], regions: (x.regions ?? []).map((r) => ({ ...r, targets: r.targets ?? [] })) })) };
}

function applySettings(raw: Settings) {
  const settings = normalizeSettings(raw);
  setLang(settings.language === "en" ? "en" : "fa");
  applyTheme(settings.theme);
  setState({ settings });
}

let mq: MediaQueryList | null = null;
export function applyTheme(theme: Settings["theme"]) {
  const root = document.documentElement;
  const resolve = () => (theme === "system" ? (mq?.matches ? "light" : "dark") : theme);
  if (!mq) {
    mq = window.matchMedia("(prefers-color-scheme: light)");
    mq.addEventListener("change", () => {
      const cur = getState().settings?.theme;
      if (cur === "system") root.dataset.theme = mq?.matches ? "light" : "dark";
    });
  }
  root.dataset.theme = resolve();
}

export async function saveSettings(patch: Partial<Settings>) {
  const s = await act<Settings>("settings.set", patch);
  if (s) applySettings(s);
  return s;
}

async function loadAll() {
  const [info, status, quality] = await Promise.all([
    call<State["info"]>("app.info").catch(() => ({})),
    call<Status>("status.get").catch(() => initialStatus),
    call<Record<string, ProbeResult>>("quality.get").catch(() => ({})),
  ]);
  // Whatever ran in a service that went away does not run any more.
  setState((s) => ({
    info,
    status,
    quality: quality ?? {},
    smart: {},
    probing: false,
    gameTest: { ...s.gameTest, running: false },
    regionTest: { ...s.regionTest, running: false },
  }));
  await Promise.all([loadProfiles(), loadSettings()]);
  call<GamesInfo>("games.list")
    .then((games) => setState({ games: normalizeGames(games) }))
    .catch(() => {});
  call<UpdateInfo | null>("ui.update")
    .then((update) => update && setState({ update }))
    .catch(() => {});
  call<UpdateState>("ui.updateState")
    .then((updateState) => setState({ updateState }))
    .catch(() => {});
}

// ---- events ----------------------------------------------------------------

/** Applies one service event to the store (exported for tests). */
export function onEvent(ev: ServiceEvent) {
  const d = ev.data;
  switch (ev.type) {
    case "service": {
      const up = !!d?.up;
      const was = state.serviceUp;
      setState({ serviceUp: up });
      if (up && was !== true) loadAll();
      break;
    }
    case "status": {
      const st = d as Status;
      const now = Date.now();
      const speed = [...state.speed, { t: now, rx: st.rxRate, tx: st.txRate }].filter((p) => now - p.t <= 60_000);
      const wasState = state.status.state;
      setState({ status: st, speed: st.state === "connected" || st.state === "reconnecting" ? speed : [] });
      if (wasState !== st.state && (st.state === "connected" || st.state === "disconnected")) loadProfiles();
      break;
    }
    case "profiles":
      loadProfiles();
      break;
    case "settings":
      if (d) applySettings(d as Settings);
      else loadSettings();
      break;
    case "probe":
      if (d?.state === "start") setState({ probing: true });
      else if (d?.state === "done") setState({ probing: false });
      else if (d?.id) setState((s) => ({ quality: { ...s.quality, [d.id]: d as ProbeResult } }));
      break;
    case "gametest":
      if (d?.state === "start")
        setState({
          gameTest: { running: true, gameId: d.gameId, regionId: d.regionId, total: (d.ids?.length ?? 0), done: 0, entries: [] },
        });
      else if (d?.state === "done")
        setState((s) => ({
          gameTest: { ...s.gameTest, running: false, ranking: d.ranking, entries: d.ranking?.entries ?? s.gameTest.entries },
        }));
      else if (d?.state === "cancelled" || d?.error) setState((s) => ({ gameTest: { ...s.gameTest, running: false } }));
      else if (d?.entry)
        setState((s) => ({
          gameTest: {
            ...s.gameTest,
            done: s.gameTest.done + (d.entry.profileId === DIRECT ? 0 : 1),
            entries: [...s.gameTest.entries, d.entry],
          },
        }));
      break;
    case "gameregions":
      if (d?.state === "start") setState({ regionTest: { running: true, gameId: d.gameId, profileId: d.profileId, items: [] } });
      else if (d?.state === "done")
        setState((s) => ({
          regionTest: { ...s.regionTest, running: false, error: d.error ? errorText(d.errorCode, d.error) : undefined, items: d.ranking ?? s.regionTest.items },
        }));
      else if (d?.state === "cancelled") setState((s) => ({ regionTest: { ...s.regionTest, running: false } }));
      else if (d?.regionId && d?.result)
        setState((s) => ({ regionTest: { ...s.regionTest, items: [...s.regionTest.items, { regionId: d.regionId, result: d.result }] } }));
      break;
    case "games":
      call<GamesInfo>("games.list")
        .then((games) => setState({ games: normalizeGames(games) }))
        .catch(() => {});
      break;
    case "monitor":
      setState({ monitor: d as MonitorSnapshot });
      break;
    case "smart":
      // Done, failed and cancelled all end it; the status tells the rest.
      setState({ smart: d?.state === "testing" || d?.state === "connecting" ? { state: d.state, profileId: d.profileId } : {} });
      if (d?.state === "failed") toast(errorText(d.errorCode, d.error), "error", 6500);
      break;
    case "update":
      setState({ update: d as UpdateInfo });
      // The home page has a card for it.
      if (d?.newer && state.page !== "home") toast(t("notify.update", { v: version(d.latest) }), "info", 8000);
      break;
    case "updateState":
      setState({ updateState: d as UpdateState });
      break;
    case "notify":
      if (d?.kind === "failover") {
        const name = state.profiles.find((p) => p.id === d.data?.to)?.name ?? "";
        toast(t("notify.failover", { name }), "info", 8000);
      } else if (d?.kind === "quota80" || d?.kind === "quota100") {
        toast(t(`notify.${d.kind}` as MessageKey, { name: d.data?.profile ?? "" }), "info", 8000);
      }
      break;
  }
}

let started = false;
export function start() {
  if (started) return;
  started = true;
  subscribe(onEvent);
  window.addEventListener("hashchange", () => setState({ page: pageFromHash() }));
  // A slow tick keeps "connected for" and "ago" labels fresh.
  setInterval(() => setState({}), 1000);
}

// ---- actions ---------------------------------------------------------------

export function connect(id?: string) {
  const target = id ?? state.settings?.lastProfileId ?? state.profiles[0]?.id;
  if (!target) return;
  const p = state.profiles.find((x) => x.id === target);
  if (p?.needsCredentials) {
    setState({ login: p });
    return;
  }
  act("tunnel.connect", { id: target });
}

export function disconnect() {
  act("tunnel.disconnect");
}

export async function smartConnect() {
  const g = state.settings?.mode === "gaming" ? state.settings.gaming : undefined;
  setState({ smart: { state: "testing" } });
  const params = g?.gameId ? { gameId: g.gameId, regionId: g.regionId ?? "" } : {};
  if ((await act("tunnel.smartConnect", params)) === undefined) setState({ smart: {} });
}

export async function importFiles(files: File[]) {
  const enc = await Promise.all(
    files.map(
      (f) =>
        new Promise<{ path: string; data: string }>((resolve, reject) => {
          const r = new FileReader();
          r.onload = () => {
            const s = String(r.result);
            resolve({ path: f.name, data: s.slice(s.indexOf(",") + 1) });
          };
          r.onerror = () => reject(r.error);
          r.readAsDataURL(f);
        }),
    ),
  );
  return reportImport(await act<ImportResult>("profiles.import", { files: enc }));
}

export async function importText(text: string) {
  const trimmed = text.trim();
  if (/^https?:\/\//i.test(trimmed) && !trimmed.includes("\n")) {
    const r = await act<{ added?: number }>("subscriptions.add", { url: trimmed, name: "" });
    if (r) toast(t("import.subscription", { n: r.added ?? 0 }), "success");
    return !!r;
  }
  return reportImport(await act<ImportResult>("profiles.import", { text: trimmed }));
}

function reportImport(res?: ImportResult): boolean {
  if (!res) return false;
  const r = { ...res, imported: res.imported ?? [], skipped: res.skipped ?? [] };
  const parts = [t("import.result", { n: r.imported.length })];
  if (r.duplicates) parts.push(t("import.duplicates", { n: r.duplicates }));
  if (r.skipped.length) parts.push(t("import.skipped", { n: r.skipped.length }));
  toast(parts.join(" · "), r.imported.length ? "success" : "info");
  loadProfiles();
  return r.imported.length > 0 || r.duplicates > 0;
}

export function tk(key: MessageKey, vars?: Record<string, string | number>) {
  return t(key, vars);
}
