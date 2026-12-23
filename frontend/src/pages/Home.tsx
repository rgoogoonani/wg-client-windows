import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Clock, Gamepad2, Globe2, KeyRound, Plus, Power, ShieldAlert, ShieldCheck, Sparkles, Sun, Database, Trophy, X } from "lucide-react";
import { useState } from "react";
import type { AppRule, Game, Profile, Settings } from "../api/types";
import { AppPicker, ruleKey, ruleLabel } from "../components/AppPicker";
import { UpdateCard } from "../components/Update";
import { LineChart, Legend } from "../components/Chart";
import { ImportDialog } from "../components/Dialogs";
import { Empty, Glass, GradeBadge, LevelDot, Modal, ProtoBadge, Segmented, Spinner, Toggle, avatarStyle, initials } from "../components/ui";
import { errorText, isolate, lang, local, t } from "../i18n";
import { axisUnit, bytesParts, duration, ms as fmtMs, rate, rateParts, tick } from "../lib/format";
import { gameOfRule } from "../lib/games";
import { act, connect, disconnect, findBestForGame, getState, saveSettings, setState, smartConnect, useStore } from "../store";

function ConnectOrb() {
  const status = useStore((s) => s.status);
  const profiles = useStore((s) => s.profiles);
  const smart = useStore((s) => s.smart);
  const st = status.state;
  const testing = smart.state === "testing" && (st === "disconnected" || st === "error");
  const busy = testing || st === "connecting" || st === "reconnecting" || st === "disconnecting";
  const on = st === "connected";
  const err = st === "error" && !testing;
  const cls = on ? "on" : busy ? "busy" : err ? "err" : "";
  const glow = on ? "rgba(52,211,153,0.45)" : busy ? "rgba(251,191,36,0.35)" : err ? "rgba(248,113,113,0.4)" : "rgba(var(--accent-rgb),0.35)";
  const click = () => {
    if (on || busy) disconnect(); // stops a smart connect too
    else if (profiles.length) connect();
  };
  const action = on ? t("home.tapDisconnect") : busy ? t("home.tapCancel") : t("home.tapConnect");
  let sub = action;
  if (err) sub = errorText(status.errorCode, status.error);
  else if (busy && !testing && status.warning) sub = errorText(status.warning, status.error);
  else if (busy && !testing && status.profileName) sub = isolate(status.profileName);
  return (
    <>
      <div className={`orb-wrap ${cls}`} style={{ ["--orb-glow" as string]: glow }}>
        <div className="orb-glow" />
        <div className="orb-ring" />
        <button className="orb" onClick={click} disabled={!profiles.length} aria-label={action} title={action}>
          <Power size={58} strokeWidth={2.2} />
        </button>
      </div>
      <div className="orb-state" aria-live="polite">
        <div className="big" style={{ color: on ? "var(--ok)" : undefined }}>
          {testing ? t("configs.testing") : t(`state.${st}`)}
        </div>
        <div className="sub">{sub}</div>
        {status.blocked && busy && !testing && <div className="sub">{t("home.blockedWaiting")}</div>}
      </div>
    </>
  );
}

/** After a failed connection: what the user can do about it. */
function FailedActions() {
  const status = useStore((s) => s.status);
  const profile = useStore((s) => s.profiles.find((p) => p.id === s.status.profileId));
  if (status.state !== "error") return null;
  const login = profile?.protocol === "openvpn" && (status.errorCode === "auth_failed" || status.errorCode === "credentials_required");
  return (
    <>
      {status.blocked && (
        <div className="notice" role="alert">
          <ShieldAlert size={20} color="var(--warn)" />
          <div style={{ flex: 1 }}>
            <div style={{ fontWeight: 700 }}>{t("home.blocked")}</div>
            <div className="muted small">{t("home.blockedHint")}</div>
          </div>
          <button className="btn sm" onClick={disconnect}>
            {t("home.unblock")}
          </button>
        </div>
      )}
      {login && (
        <button className="btn primary" onClick={() => setState({ login: profile })}>
          <KeyRound size={16} />
          {t("login.open")}
        </button>
      )}
    </>
  );
}

function Tile({ icon, label, value, unit }: { icon: React.ReactNode; label: string; value: string; unit?: string }) {
  return (
    <div className="tile">
      <div className="label">
        {icon}
        {label}
      </div>
      <div className="value num">
        {value}
        {unit && <small>{unit}</small>}
      </div>
    </div>
  );
}

function LiveTiles() {
  const status = useStore((s) => s.status);
  const [dr, du] = rateParts(status.rxRate);
  const [ur, uu] = rateParts(status.txRate);
  const [sv, su] = bytesParts(status.rx + status.tx);
  return (
    <div className="stat-tiles">
      <Tile icon={<ArrowDown size={14} color="var(--series-1)" />} label={t("home.download")} value={dr} unit={du} />
      <Tile icon={<ArrowUp size={14} color="var(--series-2)" />} label={t("home.upload")} value={ur} unit={uu} />
      <Tile icon={<Database size={14} />} label={t("home.session")} value={sv} unit={su} />
      <Tile icon={<Clock size={14} />} label={t("home.duration")} value={duration(status.since)} />
    </div>
  );
}

function ProfilePicker({ onClose }: { onClose: () => void }) {
  const profiles = useStore((s) => s.profiles);
  const quality = useStore((s) => s.quality);
  const status = useStore((s) => s.status);
  const sorted = [...profiles].sort((a, b) => {
    const qa = quality[a.id]?.quality, qb = quality[b.id]?.quality;
    if (qa?.ok && qb?.ok) return qa.score - qb.score;
    if (qa?.ok) return -1;
    if (qb?.ok) return 1;
    return a.order - b.order;
  });
  const pick = async (p: Profile) => {
    onClose();
    await saveSettings({ lastProfileId: p.id } as Partial<Settings>);
    if (status.state === "connected" || status.state === "connecting" || status.state === "reconnecting") connect(p.id);
  };
  return (
    <Modal title={t("home.selected")} onClose={onClose}>
      <div className="list" style={{ maxHeight: 420, overflow: "auto" }}>
        {sorted.map((p) => {
          const q = quality[p.id];
          return (
            <button key={p.id} className="item" style={{ cursor: "pointer", textAlign: "start", color: "inherit" }} onClick={() => pick(p)}>
              <span className="avatar" style={avatarStyle(p.name)}>
                {initials(p.name)}
              </span>
              <span className="grow">
                <span className="title ellipsis" style={{ display: "block" }}>
                  {isolate(p.name)}
                </span>
                <span className="meta">
                  <ProtoBadge p={p.protocol} />
                  <span className="ltr">{p.server}</span>
                </span>
              </span>
              <GradeBadge grade={q?.quality?.grade} ms={q?.quality?.ms} />
            </button>
          );
        })}
      </div>
    </Modal>
  );
}

function SelectedProfile() {
  const profiles = useStore((s) => s.profiles);
  const settings = useStore((s) => s.settings);
  const status = useStore((s) => s.status);
  const quality = useStore((s) => s.quality);
  const [picking, setPicking] = useState(false);
  const id = status.state !== "disconnected" && status.profileId ? status.profileId : settings?.lastProfileId;
  const p = profiles.find((x) => x.id === id) ?? profiles[0];
  if (!p) return null;
  const q = quality[p.id];
  const Chevron = lang() === "fa" ? ChevronLeft : ChevronRight;
  return (
    <>
      <Glass className="profile-pick" style={{ cursor: "pointer" }} onClick={() => setPicking(true)}>
        <span className="avatar" style={avatarStyle(p.name)}>
          {initials(p.name)}
        </span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="muted small">{t("home.selected")}</div>
          <div className="name ellipsis">{isolate(p.name)}</div>
          <div className="row small muted" style={{ gap: 8, marginTop: 2 }}>
            <ProtoBadge p={p.protocol} />
            {q?.server?.ok && (
              <span className="row" style={{ gap: 6 }}>
                <LevelDot level={q.serverLevel ?? null} />
                {t("home.serverPing")}: <b className="num" style={{ color: "var(--ink-1)" }}>{fmtMs(q.server.ms)}</b> {t("common.ms")}
              </span>
            )}
          </div>
        </div>
        <GradeBadge grade={q?.quality?.grade} ms={q?.quality?.ms} />
        <Chevron size={18} className="muted" />
      </Glass>
      {picking && <ProfilePicker onClose={() => setPicking(false)} />}
    </>
  );
}

function ModeCard() {
  const settings = useStore((s) => s.settings);
  const games = useStore((s) => s.games);
  const [pickingApp, setPickingApp] = useState(false);
  if (!settings) return null;
  const mode = settings.mode;
  const g = settings.gaming;
  const game: Game | undefined = games?.games.find((x) => x.id === g.gameId);
  const apply = (m: "everyday" | "gaming", gaming = g) => {
    if (m === "gaming" && !gaming.gameId) {
      const first = getState().games?.games[0];
      if (!first) return;
      gaming = { ...gaming, gameId: first.id };
    }
    act("mode.apply", { mode: m, gaming });
  };
  const gameApps = g.apps ?? [];
  const addApp = (r: AppRule) => {
    const apps = [...gameApps, r];
    const gameOf = (rule: AppRule) => gameOfRule(games?.games ?? [], rule);
    // A program the game list knows also picks that game's servers for the
    // ping test, unless the current test game is still among the picks.
    const known = gameOf(r);
    const keep = apps.some((x) => gameOf(x)?.id === g.gameId);
    apply("gaming", { ...g, apps, ...(known && !keep ? { gameId: known.id, regionId: "" } : {}) });
  };
  const removeApp = (r: AppRule) => apply("gaming", { ...g, apps: gameApps.filter((x) => ruleKey(x) !== ruleKey(r)) });
  return (
    <Glass className="mode-card">
      <Segmented
        block
        value={mode === "custom" ? ("custom" as const) : mode}
        onChange={(m) => m !== "custom" && apply(m)}
        options={[
          { value: "everyday", label: t("mode.everyday"), icon: <Sun size={16} /> },
          { value: "gaming", label: t("mode.gaming"), icon: <Gamepad2 size={16} /> },
          ...(mode === "custom" ? [{ value: "custom" as const, label: t("mode.custom") }] : []),
        ]}
      />
      <div className="muted small">{t(mode === "gaming" ? "mode.gamingHint" : mode === "everyday" ? "mode.everydayHint" : "mode.customHint")}</div>
      {mode === "gaming" && games && (
        <div className="col">
          <div className="col" style={{ gap: 6 }}>
            <span className="small muted">{t("mode.gameApps")}</span>
            {gameApps.length === 0 ? (
              <div className="muted small">{t("mode.noGameApps")}</div>
            ) : (
              <div className="chips">
                {gameApps.map((r) => (
                  <span key={ruleKey(r)} className="chip game-app">
                    <Gamepad2 size={14} />
                    <span className="ellipsis">{isolate(ruleLabel(r))}</span>
                    <button className="icon-btn" title={t("apps.remove")} aria-label={t("apps.remove")} onClick={() => removeApp(r)}>
                      <X size={13} />
                    </button>
                  </span>
                ))}
              </div>
            )}
            <button className="btn sm" style={{ alignSelf: "flex-start" }} onClick={() => setPickingApp(true)}>
              <Plus size={15} />
              {t("mode.pickGameApp")}
            </button>
          </div>
          <div className="grid-2" style={{ gap: 10 }}>
            <label className="col" style={{ gap: 4 }}>
              <span className="small muted">{t("mode.pickGame")}</span>
              <select className="field" value={g.gameId ?? ""} onChange={(e) => apply("gaming", { ...g, gameId: e.target.value, regionId: "" })}>
                {games.games.map((x) => (
                  <option key={x.id} value={x.id}>
                    {local(x.name)}
                  </option>
                ))}
              </select>
            </label>
            <label className="col" style={{ gap: 4 }}>
              <span className="small muted">{t("mode.region")}</span>
              <select className="field" value={g.regionId ?? ""} onChange={(e) => apply("gaming", { ...g, regionId: e.target.value })}>
                <option value="">{t("mode.anyRegion")}</option>
                {game?.regions.map((r) => (
                  <option key={r.id} value={r.id}>
                    {local(r.name)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="row">
            <span style={{ flex: 1 }}>{t("mode.includeDiscord")}</span>
            <Toggle on={g.includeDiscord} onChange={(v) => apply("gaming", { ...g, includeDiscord: v })} />
          </div>
          <button className="btn sm" style={{ alignSelf: "flex-start" }} onClick={findBestForGame}>
            <Trophy size={15} />
            {t("mode.findBest")}
          </button>
        </div>
      )}
      {pickingApp && (
        <AppPicker
          title={t("mode.pickGameApp")}
          initialTab="installed"
          single
          chosen={new Set(gameApps.map(ruleKey))}
          onAdd={addApp}
          onClose={() => setPickingApp(false)}
        />
      )}
    </Glass>
  );
}

function SpeedCard() {
  const speed = useStore((s) => s.speed);
  const status = useStore((s) => s.status);
  if (status.state !== "connected" || speed.length < 2) return null;
  const now = Date.now();
  const { div, unit } = axisUnit(Math.max(1024, ...speed.map((p) => Math.max(p.rx, p.tx))), "rate");
  return (
    <Glass className="card">
      <div className="row" style={{ marginBottom: 8 }}>
        <h3 style={{ margin: 0, flex: 1 }}>
          {t("home.liveSpeed")} <span className="muted small" style={{ fontWeight: 400 }}>({unit})</span>
        </h3>
        <Legend
          items={[
            { label: t("home.download"), color: "var(--series-1)" },
            { label: t("home.upload"), color: "var(--series-2)" },
          ]}
        />
      </div>
      <LineChart
        ariaLabel={t("home.liveSpeed")}
        height={150}
        area
        x={speed.map((p) => p.t)}
        series={[
          { key: "rx", label: t("home.download"), color: "var(--series-1)", values: speed.map((p) => p.rx / div) },
          { key: "tx", label: t("home.upload"), color: "var(--series-2)", values: speed.map((p) => p.tx / div) },
        ]}
        yFormat={tick}
        tipFormat={(v) => rate(v * div)}
        xFormat={(x) => {
          const s = Math.round((now - x) / 1000);
          return s <= 0 ? t("monitor.now") : t("monitor.secondsAgo", { n: s });
        }}
      />
    </Glass>
  );
}

function InfoChips() {
  const status = useStore((s) => s.status);
  const settings = useStore((s) => s.settings);
  if (!settings) return null;
  const chips: React.ReactNode[] = [];
  if (status.state === "connected" && status.publicIp)
    chips.push(
      <span key="ip" className="chip">
        <Globe2 size={13} />
        {t("home.ip")}: <b className="ltr">{status.publicIp}</b>
        {status.country && <b>{status.country}</b>}
      </span>,
    );
  if (settings.split.mode === "include") chips.push(<span key="s" className="chip">{t("home.split.on")}</span>);
  if (settings.split.mode === "exclude") chips.push(<span key="s" className="chip">{t("home.split.except")}</span>);
  if (settings.split.bypassIranDomains || settings.split.bypassIranIps) chips.push(<span key="ir" className="chip">{t("home.iranDirect")}</span>);
  if (settings.killSwitch)
    chips.push(
      <span key="ks" className="chip">
        <ShieldCheck size={13} />
        {t("home.killSwitch")}
      </span>,
    );
  return <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>{chips}</div>;
}

export default function HomePage() {
  const profiles = useStore((s) => s.profiles);
  const status = useStore((s) => s.status);
  const smart = useStore((s) => s.smart);
  const [adding, setAdding] = useState(false);
  if (!profiles.length) {
    return (
      <div className="page">
        <UpdateCard />
        <Glass className="card">
          <Empty icon={<Plus size={40} />} title={t("home.noConfig")}>
            <div className="small">{t("home.addHint")}</div>
            <button className="btn primary" onClick={() => setAdding(true)}>
              <Plus size={16} />
              {t("home.addFirst")}
            </button>
          </Empty>
        </Glass>
        {adding && <ImportDialog onClose={() => setAdding(false)} />}
      </div>
    );
  }
  const connected = status.state === "connected";
  return (
    <div className="page home">
      <UpdateCard />
      <div className="col" style={{ gap: 14 }}>
        <Glass className="hero">
          <ConnectOrb />
          <FailedActions />
          {connected ? (
            <LiveTiles />
          ) : (
            <button className="btn" onClick={smartConnect} disabled={!!smart.state} title={t("home.smartHint")}>
              {smart.state ? <Spinner /> : <Sparkles size={16} color="var(--accent-2)" />}
              {t("home.smart")}
            </button>
          )}
        </Glass>
        <InfoChips />
      </div>
      <div className="col" style={{ gap: 14 }}>
        <SelectedProfile />
        <ModeCard />
        <SpeedCard />
      </div>
    </div>
  );
}
