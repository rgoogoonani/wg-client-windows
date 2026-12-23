import { Activity, AlertTriangle, CheckCircle2, Gamepad2, Globe2, Laptop, Loader2, MapPin, Pause, Play, Router, Server } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import type { HopId, HopStats, Level, MonitorSnapshot } from "../api/types";
import { LineChart } from "../components/Chart";
import { Glass, LevelDot, Segmented } from "../components/ui";
import { digits, isolate, local, type MessageKey, t } from "../i18n";
import { ms as fmtMs, pct, tick } from "../lib/format";
import { levelColors, levelName, scales } from "../lib/levels";
import { act, getState, setState, useStore } from "../store";

const hopIcon: Record<HopId, ReactNode> = {
  router: <Router size={24} />,
  iran: <MapPin size={24} />,
  server: <Server size={24} />,
  internet: <Globe2 size={24} />,
  game: <Gamepad2 size={24} />,
};

const hopName: Record<HopId, MessageKey> = {
  router: "monitor.router",
  iran: "monitor.iran",
  server: "monitor.server",
  internet: "monitor.internet",
  game: "monitor.game",
};

/** Hops the user's own scale (<10 … >40 ms) applies to. */
const localHops: HopId[] = ["router", "iran", "server"];

function hopColor(h?: HopStats): string {
  if (!h || h.status === "measuring") return "var(--ink-3)";
  if (h.status === "unreachable") return levelColors[4];
  return levelColors[h.level];
}

function Hop({ h, label, icon }: { h?: HopStats; label: string; icon: ReactNode }) {
  const color = hopColor(h);
  const lit = !!h && h.status !== "measuring";
  return (
    <div className="hop" style={{ ["--hop-color" as string]: color }}>
      <div className={`node ${lit ? "lit" : ""}`} style={{ color: lit ? color : "var(--ink-2)" }}>
        {icon}
      </div>
      <div className="name">{label}</div>
      {h &&
        (h.status === "measuring" ? (
          <div className="sub">{t("monitor.measuring")}</div>
        ) : h.status === "unreachable" ? (
          <div className="ping" style={{ color }}>
            {t("monitor.unreachable")}
          </div>
        ) : (
          <>
            <div className="ping num" style={{ color }}>
              {fmtMs(h.lastMs >= 0 ? h.lastMs : h.medianMs)}
              <small> ms</small>
            </div>
            <div className="sub num">
              {t("monitor.jitter")} {fmtMs(h.jitterMs)} · {t("monitor.loss")} {pct(h.lossPct)}
            </div>
            {h.via === "tunnel" && h.id === "server" && <div className="sub">{t("monitor.viaTunnel")}</div>}
          </>
        ))}
    </div>
  );
}

function Link({ h }: { h?: HopStats }) {
  const lit = !!h && h.status === "ok";
  return <div className={`link ${lit ? "lit" : ""}`} style={{ ["--hop-color" as string]: hopColor(h) }} />;
}

function Diagnosis({ snap, paused }: { snap: MonitorSnapshot | null; paused: boolean }) {
  const code = snap?.diagnosis || "measuring";
  const key = `diag.${code}` as MessageKey;
  const level: Level | null = !snap || code === "measuring" ? null : snap.level;
  const color = level === null ? "var(--ink-3)" : levelColors[level];
  const icon =
    level === null ? <Loader2 size={22} className="spin" /> : level <= 1 ? <CheckCircle2 size={22} /> : level >= 3 ? <AlertTriangle size={22} /> : <Activity size={22} />;
  return (
    <Glass className="diag">
      <div className="icon" style={{ background: `color-mix(in srgb, ${color} 18%, transparent)`, color }}>
        {icon}
      </div>
      <div className="grow" style={{ flex: 1 }}>
        <div className="msg">{paused ? t("monitor.paused") : t(key in diagKeys ? key : "diag.measuring")}</div>
        {level !== null && !paused && (
          <div className="muted small" style={{ marginTop: 2 }}>
            {t("monitor.overall")}: <b style={{ color }}>{levelName(level)}</b>
          </div>
        )}
      </div>
    </Glass>
  );
}
const diagKeys: Record<string, true> = Object.fromEntries(
  ["measuring", "ok", "no_internet", "local_network", "isp", "server_route", "server_down", "vpn_exit", "game_server", "server_unstable"].map((c) => [`diag.${c}`, true]),
);

function Scale() {
  const rows: { label: string; bounds: number[]; unit: string; fmt?: (v: number) => string }[] = [
    { label: t("monitor.scaleLocal"), bounds: scales.ping, unit: "ms" },
    { label: t("monitor.scaleRemote"), bounds: scales.remotePing, unit: "ms" },
    { label: t("monitor.jitter"), bounds: scales.jitter, unit: "ms" },
  ];
  const range = (b: number[], i: number, unit: string) => {
    const d = (v: number) => digits(v);
    if (i === 0) return `< ${d(b[0])} ${unit}`;
    if (i === 4) return `> ${d(b[3])}`;
    return `${d(b[i - 1])}–${d(b[i])}`;
  };
  return (
    <Glass className="card">
      <h3>{t("monitor.scale")}</h3>
      <table className="hop-table">
        <thead>
          <tr>
            <th />
            {([0, 1, 2, 3, 4] as Level[]).map((l) => (
              <th key={l}>
                <span className="cell-level">
                  <LevelDot level={l} />
                  {levelName(l)}
                </span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.label}>
              <td className="muted">{r.label}</td>
              {[0, 1, 2, 3, 4].map((i) => (
                <td key={i} className="num">
                  {range(r.bounds, i, r.unit)}
                </td>
              ))}
            </tr>
          ))}
          <tr>
            <td className="muted">{t("monitor.loss")}</td>
            <td className="num">{pct(0)}</td>
            <td className="num">{`< ${pct(1)}`}</td>
            <td className="num">{`< ${pct(3)}`}</td>
            <td className="num">{`≤ ${pct(5)}`}</td>
            <td className="num">{`> ${pct(5)}`}</td>
          </tr>
        </tbody>
      </table>
    </Glass>
  );
}

function HopTable({ hops }: { hops: HopStats[] }) {
  const cell = (v: string, level: Level) => (
    <span className="cell-level">
      <LevelDot level={level} size={8} />
      <span className="num">{v}</span>
    </span>
  );
  return (
    <Glass className="card" style={{ overflowX: "auto" }}>
      <h3>{t("monitor.details")}</h3>
      <table className="hop-table">
        <thead>
          <tr>
            <th>{t("monitor.step")}</th>
            <th>{t("monitor.ping")}</th>
            <th>{t("monitor.median")}</th>
            <th>{t("monitor.minMax")}</th>
            <th>{t("monitor.jitter")}</th>
            <th>{t("monitor.fluctuation")}</th>
            <th>{t("monitor.spikes")}</th>
            <th>{t("monitor.loss")}</th>
            <th>{t("monitor.method")}</th>
          </tr>
        </thead>
        <tbody>
          {hops.map((h) => (
            <tr key={h.id}>
              <td style={{ fontWeight: 600 }}>{h.id === "game" && h.label ? h.label : t(hopName[h.id])}</td>
              {h.status !== "ok" ? (
                <td colSpan={7} className="muted">
                  {h.status === "measuring" ? t("monitor.measuring") : t("monitor.unreachable")}
                </td>
              ) : (
                <>
                  <td>{cell(fmtMs(h.lastMs >= 0 ? h.lastMs : h.medianMs), h.pingLevel)}</td>
                  <td className="num">{fmtMs(h.medianMs)}</td>
                  <td className="num">
                    {fmtMs(h.minMs)}–{fmtMs(h.maxMs)}
                  </td>
                  <td>{cell(fmtMs(h.jitterMs), h.jitterLevel)}</td>
                  <td className="num">{fmtMs(h.fluctuationMs)}</td>
                  <td className="num">{digits(h.spikes)}</td>
                  <td>{cell(pct(h.lossPct), h.lossLevel)}</td>
                </>
              )}
              <td className="muted small">
                {[h.method ? t(`games.method.${h.method}`) : "", h.via === "tunnel" ? t("monitor.tunnel") : ""].filter(Boolean).join(" · ")}
                {h.ip && (
                  <>
                    {" · "}
                    <bdi>
                      {h.ip}
                      {h.port ? `:${h.port}` : ""}
                    </bdi>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Glass>
  );
}

function History({ hops }: { hops: HopStats[] }) {
  const withData = hops.filter((h) => h.history.length > 0);
  const [sel, setSel] = useState<HopId>("server");
  const h = withData.find((x) => x.id === sel) ?? withData.find((x) => x.id === "server") ?? withData[0];
  if (!h) return null;
  const local = localHops.includes(h.id);
  const bounds = local ? scales.ping : scales.remotePing;
  const n = h.history.length;
  const x = h.history.map((_, i) => i - (n - 1)); // seconds relative to now
  const values = h.history.map((v) => (v < 0 ? null : v));
  const lost = h.history.filter((v) => v < 0).length;
  return (
    <Glass className="card">
      <div className="row" style={{ marginBottom: 10, flexWrap: "wrap" }}>
        <h3 style={{ margin: 0 }}>{t("monitor.historyOf", { name: h.id === "game" && h.label ? h.label : t(hopName[h.id]) })}</h3>
        <span style={{ flex: 1 }} />
        {withData.length > 1 && (
          <Segmented
            value={h.id}
            onChange={setSel}
            options={withData.map((x) => ({ value: x.id, label: t(hopName[x.id]) }))}
          />
        )}
      </div>
      <LineChart
        x={x}
        height={190}
        ariaLabel={t("monitor.history")}
        series={[{ key: h.id, label: t("monitor.ping"), color: "var(--series-1)", values }]}
        yFormat={tick}
        tipFormat={(v) => `${fmtMs(v)} ms`}
        xFormat={(s) => (s === 0 ? t("monitor.now") : t("monitor.secondsAgo", { n: -s }))}
        refLines={bounds.map((b) => ({ value: b, label: `${digits(b)} ms` }))}
        minY={bounds[1]}
        area
      />
      <div className="levels" style={{ marginTop: 10 }}>
        <span>
          {t("monitor.median")}: <b className="num">{fmtMs(h.medianMs)} ms</b>
        </span>
        <span>
          {t("monitor.fluctuation")}: <b className="num">{fmtMs(h.fluctuationMs)} ms</b>
        </span>
        <span>
          {t("monitor.spikes")}: <b className="num">{digits(h.spikes)}</b>
        </span>
        <span>
          {t("monitor.lost")}: <b className="num">{digits(lost)}</b>
        </span>
      </div>
    </Glass>
  );
}

export default function MonitorPage() {
  const snap = useStore((s) => s.monitor);
  const profiles = useStore((s) => s.profiles);
  const status = useStore((s) => s.status);
  const settings = useStore((s) => s.settings);
  const games = useStore((s) => s.games);
  const [paused, setPaused] = useState(false);
  const [profileId, setProfileId] = useState("");
  const gaming = settings?.mode === "gaming" ? settings.gaming : undefined;

  // The service stops the monitor 30 s after the last request, so the page
  // renews it while it is open.
  useEffect(() => {
    if (paused) return;
    const params = { profileId, gameId: gaming?.gameId ?? "", regionId: gaming?.regionId ?? "" };
    const start = () =>
      act<MonitorSnapshot>("monitor.start", params).then((s) => {
        if (s && (!getState().monitor || getState().monitor?.profileId !== s.profileId)) setState({ monitor: s });
      });
    start();
    const id = setInterval(start, 15_000);
    return () => clearInterval(id);
  }, [paused, profileId, gaming?.gameId, gaming?.regionId, status.state]);

  const hops = snap?.hops ?? [];
  const byId = useMemo(() => Object.fromEntries(hops.map((h) => [h.id, h])) as Partial<Record<HopId, HopStats>>, [hops]);
  const current = snap?.profileId ?? profileId;
  const game = gaming?.gameId ? games?.games.find((g) => g.id === gaming.gameId) : undefined;
  const order: HopId[] = ["router", "iran", "server", "internet", "game"];
  const shown = order.filter((id) => byId[id] || id === "router" || id === "iran" || id === "server");

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("monitor.title")}</h1>
          <p>{t("monitor.hint")}</p>
        </div>
        <span className="spacer" />
        <label className="row small" style={{ gap: 8 }}>
          <span className="muted">{t("monitor.forConfig")}</span>
          <select className="field" style={{ width: "auto", minWidth: 160 }} value={current} onChange={(e) => setProfileId(e.target.value)}>
            {!current && <option value="">–</option>}
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {isolate(p.name)}
              </option>
            ))}
          </select>
        </label>
        <button
          className="btn"
          onClick={() => {
            if (!paused) act("monitor.stop");
            setPaused(!paused);
          }}
        >
          {paused ? <Play size={15} /> : <Pause size={15} />}
          {paused ? t("monitor.start") : t("monitor.stop")}
        </button>
      </div>

      <Diagnosis snap={snap} paused={paused} />

      <Glass className="path" role="list" aria-label={t("monitor.title")}>
        <Hop label={t("monitor.you")} icon={<Laptop size={24} />} h={undefined} />
        {shown.map((id) => (
          <div key={id} style={{ display: "contents" }}>
            <Link h={byId[id]} />
            <Hop h={byId[id]} label={id === "game" && game ? local(game.name) : t(hopName[id])} icon={hopIcon[id]} />
          </div>
        ))}
      </Glass>
      {status.state !== "connected" && <div className="muted small" style={{ paddingInline: 6 }}>{t("monitor.notConnected")}</div>}

      <History hops={hops} />
      {hops.length > 0 && <HopTable hops={hops} />}
      <Scale />
    </div>
  );
}
