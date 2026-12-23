import { Gamepad2, MapPin, Play, RefreshCw, Search, Square, Trophy, Zap } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { Game, GameEntry, GameRanking } from "../api/types";
import { Empty, Glass, GradeBadge, LevelDot, ProtoBadge, Segmented, Spinner, avatarStyle, initials } from "../components/ui";
import { call } from "../api/transport";
import { ago, ms as fmtMs, pct } from "../lib/format";
import { better, levelOf, scales } from "../lib/levels";
import { digits, isolate, local, problemText, t } from "../i18n";
import { DIRECT, act, connect, getState, saveSettings, setState, useStore } from "../store";

type Platform = "all" | "pc" | "mobile";

export function GameIcon({ game, size = 34 }: { game: Game; size?: number }) {
  const name = game.name.en;
  return (
    <span className="game-icon" style={{ ...avatarStyle(name), width: size, height: size }}>
      {initials(name)}
    </span>
  );
}

function MethodChip({ e }: { e: GameEntry }) {
  const m = e.result.method;
  if (!m) return null;
  return (
    <span className="chip" title={e.result.host ? `${e.result.host}${e.result.port ? ":" + e.result.port : ""}` : undefined}>
      {t(`games.method.${m}`)}
    </span>
  );
}

/** One measured config (or the "without VPN" baseline). */
function ResultRow({ e, rank, baseline }: { e: GameEntry; rank?: number; baseline?: GameEntry }) {
  const profiles = useStore((s) => s.profiles);
  const status = useStore((s) => s.status);
  const direct = e.profileId === DIRECT;
  const p = profiles.find((x) => x.id === e.profileId);
  if (!direct && !p) return null;
  const r = e.result;
  const name = direct ? t("games.direct") : p!.name;
  const level = r.ok ? levelOf(r.ms, scales.remotePing) : null;
  const active = !direct && status.profileId === e.profileId && status.state === "connected";
  let delta: string | null = null;
  if (!direct && r.ok && baseline?.result.ok) {
    const d = Math.round(baseline.result.ms - r.ms);
    if (Math.abs(d) >= 3) delta = d > 0 ? t("games.faster", { n: d }) : t("games.slower", { n: -d });
  }
  return (
    <div className={`item ${direct ? "baseline" : ""} ${active ? "active" : ""}`}>
      {rank !== undefined ? <span className={`rank ${rank === 1 ? "first" : ""}`}>{digits(rank)}</span> : <span className="rank" style={{ visibility: "hidden" }} />}
      {direct ? (
        <span className="avatar" style={{ background: "var(--field)", color: "var(--ink-2)" }}>
          <Zap size={16} />
        </span>
      ) : (
        <span className="avatar" style={avatarStyle(name)}>
          {initials(name)}
        </span>
      )}
      <div className="grow">
        <div className="title ellipsis">{isolate(name)}</div>
        <div className="meta">
          {p && <ProtoBadge p={p.protocol} />}
          {r.ok && <MethodChip e={e} />}
          {r.ok && (
            <span>
              {t("games.jitter")}: <b className="num">{fmtMs(r.jitterMs)}</b>
            </span>
          )}
          {r.ok && (
            <span>
              {t("games.loss")}: <b className="num">{pct(r.lossPct)}</b>
            </span>
          )}
          {delta && <span>{delta}</span>}
          {!r.ok && (
            <span style={problemText(e.errorCode) ? { color: "var(--warn)" } : undefined}>
              {e.errorCode === "connect_required" ? t("games.connectFirst") : (problemText(e.errorCode) ?? t("grade.unreachable"))}
            </span>
          )}
        </div>
      </div>
      {r.ok ? (
        <div className="metric">
          <div className="v num row" style={{ justifyContent: "center", gap: 6 }}>
            <LevelDot level={level} />
            {fmtMs(r.ms)}
            <small>ms</small>
          </div>
          <div className="k">{t("monitor.ping")}</div>
        </div>
      ) : null}
      <GradeBadge grade={r.grade} />
      {!direct &&
        (active ? (
          <span className="chip" style={{ color: "var(--ok)" }}>
            {t("state.connected")}
          </span>
        ) : e.errorCode === "connect_required" ? (
          <button className="btn sm" onClick={() => connect(e.profileId)}>
            {t("configs.connect")}
          </button>
        ) : (
          <button className="btn sm primary" disabled={!r.ok} onClick={() => connect(e.profileId)}>
            {t("configs.connect")}
          </button>
        ))}
    </div>
  );
}

function RegionFinder({ game }: { game: Game }) {
  const rt = useStore((s) => s.regionTest);
  const profiles = useStore((s) => s.profiles);
  const status = useStore((s) => s.status);
  const mine = rt.gameId === game.id;
  const items = mine ? [...rt.items].sort((a, b) => better(a.result, b.result)) : [];
  const max = Math.max(1, ...items.filter((i) => i.result.ok).map((i) => i.result.ms));
  const via =
    rt.profileId === DIRECT ? t("games.direct") : profiles.find((p) => p.id === rt.profileId)?.name ?? (status.state === "connected" ? status.profileName : "");
  const regionName = (id: string) => local(game.regions.find((r) => r.id === id)?.name) || id;
  return (
    <Glass className="card">
      <div className="row" style={{ marginBottom: 10 }}>
        <MapPin size={17} color="var(--accent-2)" />
        <h3 style={{ margin: 0 }}>{t("games.regions")}</h3>
        <span className="spacer" style={{ flex: 1 }} />
        <button className="btn sm" disabled={rt.running} onClick={() => act("games.regions", { gameId: game.id, profileId: "" })}>
          {rt.running && mine ? <Spinner size={14} /> : <Search size={14} />}
          {t("games.findRegion")}
        </button>
      </div>
      {!mine || (!items.length && !rt.running) ? (
        <div className="muted small">{t("games.regionsHint")}</div>
      ) : (
        <>
          {via && <div className="muted small" style={{ marginBottom: 6 }}>{t("games.regionsVia", { name: via })}</div>}
          {rt.error && <div className="small" style={{ color: "var(--bad)" }}>{rt.error}</div>}
          {items.map((i, n) => (
            <div key={i.regionId} className="bar-row">
              <span className="ellipsis">
                {n === 0 && i.result.ok && <Trophy size={13} color="var(--warn)" style={{ marginInlineEnd: 6, verticalAlign: -2 }} />}
                {regionName(i.regionId)}
              </span>
              <div className="bar-track">
                {i.result.ok && (
                  <div
                    className="bar-fill"
                    style={{
                      width: `${Math.max(2, (i.result.ms / max) * 100)}%`,
                      background: `var(--lv-${levelOf(i.result.ms, scales.remotePing)})`,
                    }}
                  />
                )}
              </div>
              <span className="num small" style={{ minWidth: 64, textAlign: "end" }}>
                {i.result.ok ? fmtMs(i.result.ms) : t("grade.unreachable")}
              </span>
            </div>
          ))}
          {rt.running && (
            <div className="row muted small" style={{ marginTop: 6 }}>
              <Spinner size={13} />
              {t("common.loading")}
            </div>
          )}
        </>
      )}
    </Glass>
  );
}

export default function GamesPage() {
  const games = useStore((s) => s.games);
  const test = useStore((s) => s.gameTest);
  const settings = useStore((s) => s.settings);
  const profiles = useStore((s) => s.profiles);
  const [platform, setPlatform] = useState<Platform>("all");
  const [q, setQ] = useState("");
  const [gameId, setGameId] = useState<string>(() => getState().settings?.gaming.gameId || "pubg-mobile");
  const [regionId, setRegionId] = useState<string>(() => getState().settings?.gaming.regionId || "");
  const [full, setFull] = useState<Game | null>(null);
  const [last, setLast] = useState<GameRanking | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (games?.games ?? []).filter((g) => {
      if (platform === "mobile" && !g.platforms.includes("android")) return false;
      if (platform === "pc" && g.platforms.includes("android")) return false;
      return !needle || g.name.en.toLowerCase().includes(needle) || (g.name.fa ?? "").includes(needle) || g.id.includes(needle);
    });
  }, [games, q, platform]);

  const summary = games?.games.find((g) => g.id === gameId) ?? games?.games[0];
  // Games such as CS2 resolve their regions at run time (games.get).
  useEffect(() => {
    if (!summary) return;
    setFull(summary.regions.length ? summary : null);
    if (!summary.regions.length) {
      call<Game>("games.get", { id: summary.id })
        .then((g) => setFull(g))
        .catch(() => setFull(summary));
    }
  }, [summary]);
  const game = full && full.id === summary?.id ? full : null;
  const region = game?.regions.find((r) => r.id === regionId) ?? game?.regions[0];

  useEffect(() => {
    if (!game || !region) return;
    setLast(null);
    call<GameRanking | null>("games.last", { gameId: game.id, regionId: region.id })
      .then((r) => setLast(r))
      .catch(() => {});
  }, [game?.id, region?.id]);

  const live = test.gameId === game?.id && test.regionId === region?.id;
  const entries = live && (test.running || test.entries.length) ? test.entries : last?.entries ?? [];
  const baseline = entries.find((e) => e.profileId === DIRECT);
  const ranked = entries.filter((e) => e.profileId !== DIRECT && profiles.some((p) => p.id === e.profileId)).sort((a, b) => better(a.result, b.result));
  const best = ranked[0]?.result.ok ? ranked[0] : undefined;
  const bestProfile = best && profiles.find((p) => p.id === best.profileId);
  const at = live && test.ranking ? test.ranking.at : last?.at;

  const pick = (g: Game) => {
    setGameId(g.id);
    setRegionId("");
  };
  const run = () => {
    if (!game || !region) return;
    setState({ gameTest: { running: true, gameId: game.id, regionId: region.id, total: profiles.length, done: 0, entries: [] } });
    const started = act("games.test", { gameId: game.id, regionId: region.id, ids: [], direct: true });
    started.then((r) => r === undefined && setState((s) => ({ gameTest: { ...s.gameTest, running: false } })));
    if (settings?.mode === "gaming" && settings.gaming.gameId !== game.id) return;
    // Remember the choice for gaming mode and smart connect.
    if (settings && (settings.gaming.gameId !== game.id || settings.gaming.regionId !== region.id))
      saveSettings({ gaming: { ...settings.gaming, gameId: game.id, regionId: region.id } });
  };

  // "Find the best config" on the home page opens this page and starts the test.
  const autoRun = useStore((s) => s.autoGameTest);
  useEffect(() => {
    if (!autoRun || !game || !region || test.running) return;
    setState({ autoGameTest: false });
    run();
  }, [autoRun, game?.id, region?.id]);

  if (!games) {
    return (
      <div className="page">
        <Glass className="card">
          <Empty icon={<Spinner size={28} />} title={t("common.loading")} />
        </Glass>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("games.title")}</h1>
          <p>{t("games.hint")}</p>
        </div>
        <span className="spacer" />
        <button
          className="btn ghost sm"
          title={games.updated ? t("games.lastRun", { time: ago(games.updated) }) : undefined}
          disabled={refreshing}
          onClick={async () => {
            setRefreshing(true);
            await act("games.refresh");
            setRefreshing(false);
          }}
        >
          {refreshing ? <Spinner size={14} /> : <RefreshCw size={14} />}
          {t("games.refresh")}
        </button>
      </div>

      <Glass className="card col">
        <div className="row" style={{ flexWrap: "wrap" }}>
          <div className="search" style={{ flex: 1, minWidth: 200 }}>
            <Search size={16} />
            <input className="field" placeholder={t("games.search")} value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Segmented
            value={platform}
            onChange={setPlatform}
            options={[
              { value: "all", label: t("games.all") },
              { value: "pc", label: t("games.pc") },
              { value: "mobile", label: t("games.mobile") },
            ]}
          />
        </div>
        <div className="games-grid scroll">
          {list.map((g) => (
            <button key={g.id} className={`game ${g.id === summary?.id ? "on" : ""}`} onClick={() => pick(g)} aria-pressed={g.id === summary?.id}>
              <GameIcon game={g} />
              <span className="ellipsis" style={{ fontWeight: 600, fontSize: 13 }}>
                {local(g.name)}
              </span>
            </button>
          ))}
          {!list.length && <div className="muted small">{t("games.none")}</div>}
        </div>
      </Glass>

      {summary && (
        <Glass className="card col">
          <div className="row" style={{ flexWrap: "wrap" }}>
            <GameIcon game={summary} size={40} />
            <div className="grow" style={{ minWidth: 160 }}>
              <div style={{ fontWeight: 700, fontSize: 16 }}>{local(summary.name)}</div>
              {at && <div className="muted small">{t("games.lastRun", { time: ago(at) })}</div>}
            </div>
            {!game ? (
              <Spinner />
            ) : (
              <label className="row small" style={{ gap: 8 }}>
                <span className="muted">{t("games.region")}</span>
                <select className="field" style={{ width: "auto", minWidth: 170 }} value={region?.id ?? ""} onChange={(e) => setRegionId(e.target.value)}>
                  {game.regions.map((r) => (
                    <option key={r.id} value={r.id}>
                      {local(r.name)}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {test.running ? (
              <button className="btn" onClick={() => act("games.cancel")}>
                <Square size={14} />
                {t("games.cancel")}
              </button>
            ) : (
              <button className="btn primary" disabled={!region || !profiles.length} onClick={run}>
                <Play size={15} />
                {t("games.run")}
              </button>
            )}
          </div>
          {test.running && live && (
            <div className="col" style={{ gap: 6 }}>
              <div className="muted small">{t("games.running", { done: test.done, total: Math.max(test.total, test.done) })}</div>
              <div className="progress">
                <i style={{ width: `${test.total ? (test.done / test.total) * 100 : 5}%` }} />
              </div>
            </div>
          )}
        </Glass>
      )}

      {bestProfile && best && !test.running && (
        <Glass className="card best-card">
          <div className="row" style={{ flexWrap: "wrap" }}>
            <Trophy size={22} color="var(--warn)" />
            <div className="grow">
              <div className="muted small">{t("games.best", { game: summary ? local(summary.name) : "" })}</div>
              <div style={{ fontWeight: 700, fontSize: 17 }}>{isolate(bestProfile.name)}</div>
            </div>
            <div className="metric">
              <div className="v num">
                {fmtMs(best.result.ms)}
                <small>ms</small>
              </div>
              <div className="k">{t("monitor.ping")}</div>
            </div>
            <GradeBadge grade={best.result.grade} />
            <button className="btn primary" onClick={() => connect(best.profileId)}>
              {t("games.connectBest")}
            </button>
          </div>
        </Glass>
      )}

      {entries.length > 0 ? (
        <div className="list">
          {baseline && <ResultRow e={baseline} />}
          {ranked.map((e, i) => (
            <ResultRow key={e.profileId} e={e} rank={e.result.ok ? i + 1 : undefined} baseline={baseline} />
          ))}
        </div>
      ) : (
        !test.running && (
          <Glass className="card">
            <Empty icon={<Gamepad2 size={38} />} title={t("games.noResult")}>
              <div className="small">{t("games.hint")}</div>
            </Empty>
          </Glass>
        )
      )}

      {game && game.regions.length > 1 && <RegionFinder game={game} />}
    </div>
  );
}
