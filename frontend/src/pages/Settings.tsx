import { Copy, Download, ExternalLink, FileText, Info, Link2, RefreshCw, Trash2 } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import type { LogLine, Settings, Subscription, UpdateInfo } from "../api/types";
import { call, inWails } from "../api/transport";
import { Confirm, Glass, Segmented, Setting, Spinner, Toggle } from "../components/ui";
import { Logo } from "../components/Shell";
import { digits, t } from "../i18n";
import { ago } from "../lib/format";
import { act, saveSettings, toast, useStore } from "../store";

const RELEASES = "https://github.com/rgoogoonani/wg-client/releases";

function Section({ title, children }: { title: ReactNode; children: ReactNode }) {
  return (
    <Glass className="card">
      <h3>{title}</h3>
      {children}
    </Glass>
  );
}

export function openURL(url: string) {
  if (inWails) act("ui.openURL", { url });
  else window.open(url, "_blank", "noopener");
}

function Startup() {
  const [on, setOn] = useState<boolean | null>(null);
  useEffect(() => {
    if (!inWails) return;
    call<boolean>("ui.autostart")
      .then((v) => setOn(!!v))
      .catch(() => {});
  }, []);
  if (!inWails || on === null) return null;
  return (
    <Setting label={t("settings.startup")}>
      <Toggle
        on={on}
        label={t("settings.startup")}
        onChange={async (v) => {
          setOn(v);
          const r = await act<boolean>("ui.autostart", { enabled: v });
          if (r === undefined) setOn(!v);
        }}
      />
    </Setting>
  );
}

function Dns({ s }: { s: Settings }) {
  const [text, setText] = useState((s.customDns ?? []).join(", "));
  const [err, setErr] = useState(false);
  const parse = (v: string) =>
    v
      .split(/[\s,،]+/)
      .map((x) => x.trim())
      .filter(Boolean);
  const valid = (x: string) => /^(\d{1,3}\.){3}\d{1,3}$/.test(x) || /^[0-9a-f:]+:[0-9a-f:]*$/i.test(x);
  const commit = () => {
    const list = parse(text);
    if (list.some((x) => !valid(x))) {
      setErr(true);
      return;
    }
    setErr(false);
    if (list.join(",") !== (s.customDns ?? []).join(",")) saveSettings({ customDns: list, useCustomDns: list.length > 0 && s.useCustomDns });
  };
  return (
    <>
      <Setting label={t("settings.customDns")} hint={t("settings.customDnsHint")}>
        <Toggle on={s.useCustomDns} label={t("settings.customDns")} onChange={(v) => saveSettings({ useCustomDns: v, customDns: parse(text) })} disabled={!parse(text).length && !s.useCustomDns && false} />
      </Setting>
      {s.useCustomDns && (
        <div style={{ paddingBottom: 10 }}>
          <input
            className="field ltr"
            value={text}
            placeholder="1.1.1.1, 8.8.8.8"
            onChange={(e) => setText(e.target.value)}
            onBlur={commit}
            onKeyDown={(e) => e.key === "Enter" && commit()}
            aria-invalid={err}
            style={err ? { borderColor: "var(--bad)" } : undefined}
          />
          {err && <div className="small" style={{ color: "var(--bad)", marginTop: 4 }}>{t("settings.dnsInvalid")}</div>}
        </div>
      )}
    </>
  );
}

function Mtu({ s }: { s: Settings }) {
  const [v, setV] = useState(s.mtuOverride ? String(s.mtuOverride) : "");
  const commit = () => {
    const n = parseInt(v, 10);
    const next = Number.isFinite(n) && n >= 1280 && n <= 1500 ? n : 0;
    setV(next ? String(next) : "");
    if (next !== (s.mtuOverride ?? 0)) saveSettings({ mtuOverride: next });
  };
  return (
    <Setting label={t("settings.mtu")} hint={t("settings.mtuHint")}>
      <input
        className="field ltr num"
        style={{ width: 110 }}
        inputMode="numeric"
        placeholder={t("settings.auto")}
        value={v}
        onChange={(e) => setV(e.target.value.replace(/[^0-9]/g, ""))}
        onBlur={commit}
        onKeyDown={(e) => e.key === "Enter" && commit()}
      />
    </Setting>
  );
}

function Updates({ s }: { s: Settings }) {
  const [busy, setBusy] = useState(false);
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const check = async () => {
    setBusy(true);
    const r = await act<UpdateInfo>("ui.checkUpdate");
    setBusy(false);
    if (r) setInfo(r);
  };
  return (
    <Section title={t("settings.updates")}>
      <Setting label={t("settings.checkUpdates")}>
        <Toggle on={s.checkUpdates} label={t("settings.checkUpdates")} onChange={(v) => saveSettings({ checkUpdates: v })} />
      </Setting>
      <div className="row" style={{ paddingTop: 10, flexWrap: "wrap" }}>
        <button className="btn sm" disabled={busy} onClick={check}>
          {busy ? <Spinner size={14} /> : <RefreshCw size={14} />}
          {t("settings.checkNow")}
        </button>
        {info && !info.newer && <span className="muted small">{t("settings.upToDate")}</span>}
        {info?.newer && (
          <>
            <span className="small" style={{ fontWeight: 600 }}>
              {t("settings.updateAvailable", { v: digits(info.latest) })}
            </span>
            <button className="btn sm primary" onClick={() => openURL(info.asset || info.url)}>
              <Download size={14} />
              {t("settings.download")}
            </button>
          </>
        )}
      </div>
      {info?.newer && info.notes && (
        <div className="logs" style={{ marginTop: 10, maxHeight: 160 }}>
          {info.notes}
        </div>
      )}
    </Section>
  );
}

function Subscriptions() {
  const [subs, setSubs] = useState<Subscription[] | null>(null);
  const [busy, setBusy] = useState<string>("");
  const [del, setDel] = useState<Subscription | null>(null);
  const [withConfigs, setWithConfigs] = useState(false);
  const load = () =>
    call<Subscription[]>("subscriptions.list")
      .then((l) => setSubs(l ?? []))
      .catch(() => setSubs([]));
  useEffect(() => {
    load();
  }, []);
  return (
    <Section title={t("settings.subscriptions")}>
      {subs === null ? (
        <Spinner />
      ) : subs.length === 0 ? (
        <div className="muted small">{t("settings.subNone")}</div>
      ) : (
        <div className="list">
          {subs.map((s) => (
            <div key={s.id} className="item compact">
              <span className="app-icon ph">
                <Link2 size={16} />
              </span>
              <div className="grow">
                <div className="title ellipsis">{s.name || s.url}</div>
                <div className="meta">
                  <span>{t("settings.subCount", { n: s.count })}</span>
                  <span>{t("settings.subUpdated", { time: ago(s.lastUpdate) })}</span>
                  {s.lastError && <span style={{ color: "var(--bad)" }}>{s.lastError}</span>}
                </div>
              </div>
              <button
                className="btn sm"
                disabled={busy === s.id}
                onClick={async () => {
                  setBusy(s.id);
                  const r = await act<{ added?: number }>("subscriptions.refresh", { id: s.id });
                  setBusy("");
                  if (r) toast(t("import.subscription", { n: r.added ?? 0 }), "success");
                  load();
                }}
              >
                {busy === s.id ? <Spinner size={14} /> : <RefreshCw size={14} />}
                {t("settings.subRefresh")}
              </button>
              <button className="btn ghost sm icon" title={t("settings.subDelete")} aria-label={t("settings.subDelete")} onClick={() => (setWithConfigs(false), setDel(s))}>
                <Trash2 size={15} />
              </button>
            </div>
          ))}
        </div>
      )}
      {del && (
        <Confirm
          danger
          text={
            <div className="col">
              <div>{t("settings.subDeleteConfirm", { name: del.name || del.url })}</div>
              <label className="row small" style={{ gap: 8 }}>
                <input type="checkbox" checked={withConfigs} onChange={(e) => setWithConfigs(e.target.checked)} />
                {t("settings.subDeleteConfigs")}
              </label>
            </div>
          }
          onClose={() => setDel(null)}
          onYes={async () => {
            await act("subscriptions.delete", { id: del.id, deleteProfiles: withConfigs });
            load();
          }}
        />
      )}
    </Section>
  );
}

function Logs() {
  const [lines, setLines] = useState<LogLine[] | null>(null);
  const show = () =>
    call<LogLine[]>("logs.get")
      .then((l) => setLines(l ?? []))
      .catch(() => setLines([]));
  const text = (lines ?? []).map((l) => `${l.t}  ${l.msg}`).join("\n");
  return (
    <Section title={t("settings.logs")}>
      <div className="row">
        <button className="btn sm" onClick={show}>
          <FileText size={14} />
          {lines ? t("settings.refreshLogs") : t("settings.showLogs")}
        </button>
        {lines && (
          <button
            className="btn sm ghost"
            onClick={() => navigator.clipboard.writeText(text).then(() => toast(t("common.copied"), "success", 1800))}
          >
            <Copy size={14} />
            {t("settings.copyLogs")}
          </button>
        )}
      </div>
      {lines && (
        <div className="logs" style={{ marginTop: 10 }}>
          {text || "–"}
        </div>
      )}
    </Section>
  );
}

export default function SettingsPage() {
  const s = useStore((st) => st.settings);
  const info = useStore((st) => st.info);
  if (!s) return null;
  const set = (patch: Partial<Settings>) => saveSettings(patch);
  return (
    <div className="page">
      <div className="page-head">
        <h1>{t("settings.title")}</h1>
      </div>

      <Section title={t("settings.general")}>
        <Setting label={t("settings.language")}>
          <Segmented
            value={s.language}
            onChange={(language) => set({ language })}
            options={[
              { value: "fa", label: "فارسی" },
              { value: "en", label: "English" },
            ]}
          />
        </Setting>
        <Setting label={t("settings.theme")}>
          <Segmented
            value={s.theme}
            onChange={(theme) => set({ theme })}
            options={[
              { value: "dark", label: t("settings.theme.dark") },
              { value: "light", label: t("settings.theme.light") },
              { value: "system", label: t("settings.theme.system") },
            ]}
          />
        </Setting>
        <Startup />
        <Setting label={t("settings.autoConnect")} hint={t("settings.autoConnectHint")}>
          <Toggle on={s.autoConnect} label={t("settings.autoConnect")} onChange={(v) => set({ autoConnect: v })} />
        </Setting>
        <Setting label={t("settings.notifications")}>
          <Toggle on={s.notifications} label={t("settings.notifications")} onChange={(v) => set({ notifications: v })} />
        </Setting>
      </Section>

      <Section title={t("settings.connection")}>
        <Setting label={t("settings.killSwitch")} hint={t("settings.killSwitchHint")}>
          <Toggle on={s.killSwitch} label={t("settings.killSwitch")} onChange={(v) => set({ killSwitch: v })} />
        </Setting>
        <Setting label={t("settings.autoReconnect")}>
          <Toggle on={s.autoReconnect} label={t("settings.autoReconnect")} onChange={(v) => set({ autoReconnect: v })} />
        </Setting>
        <Setting label={t("settings.failover")} hint={t("settings.failoverHint")}>
          <Toggle on={s.failover} label={t("settings.failover")} onChange={(v) => set({ failover: v })} />
        </Setting>
        <Setting label={t("settings.allowLan")}>
          <Toggle on={s.allowLan} label={t("settings.allowLan")} onChange={(v) => set({ allowLan: v })} />
        </Setting>
        <Setting label={t("settings.blockIpv6")}>
          <Toggle on={s.blockIpv6} label={t("settings.blockIpv6")} onChange={(v) => set({ blockIpv6: v })} />
        </Setting>
        <Dns s={s} />
        <Mtu s={s} />
      </Section>

      <Section title={t("settings.gaming")}>
        <Setting label={t("settings.pauseBackground")}>
          <Toggle on={s.gaming.pauseBackground} label={t("settings.pauseBackground")} onChange={(v) => set({ gaming: { ...s.gaming, pauseBackground: v } })} />
        </Setting>
        <Setting label={t("settings.quietNotifications")}>
          <Toggle on={s.gaming.quietNotifications} label={t("settings.quietNotifications")} onChange={(v) => set({ gaming: { ...s.gaming, quietNotifications: v } })} />
        </Setting>
      </Section>

      <Subscriptions />
      <Updates s={s} />
      <Logs />

      <Section title={t("settings.about")}>
        <div className="row" style={{ flexWrap: "wrap" }}>
          <Logo size={34} />
          <div className="grow" style={{ flex: 1 }}>
            <div style={{ fontWeight: 700 }}>{t("app.name")}</div>
            <div className="muted small num">{t("settings.version", { v: digits(String(info.version ?? "dev")) })}</div>
          </div>
          <button className="btn sm ghost" onClick={() => openURL(RELEASES)}>
            <ExternalLink size={14} />
            {t("settings.releases")}
          </button>
        </div>
        <div className="muted small row" style={{ marginTop: 10, gap: 6 }}>
          <Info size={13} />
          {t("settings.licenses")}
        </div>
      </Section>
    </div>
  );
}
