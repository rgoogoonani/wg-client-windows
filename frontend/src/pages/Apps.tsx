import { AppWindow, FolderOpen, Gamepad2, Globe, MessageCircle, Plus, Search, Send, Trash2, Users } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import type { AppInfo, AppRule, Settings, SplitMode } from "../api/types";
import { call, inWails } from "../api/transport";
import { Empty, Glass, Modal, Segmented, Setting, Spinner, Toggle } from "../components/ui";
import { t, type MessageKey } from "../i18n";
import { act, getState, loadSettings, saveSettings, setState, toast, useStore } from "../store";

const presets: { id: string; icon: ReactNode }[] = [
  { id: "games", icon: <Gamepad2 size={15} /> },
  { id: "discord", icon: <MessageCircle size={15} /> },
  { id: "browsers", icon: <Globe size={15} /> },
  { id: "telegram", icon: <Send size={15} /> },
  { id: "social", icon: <Users size={15} /> },
];

const key = (r: AppRule) => `${r.kind}:${r.value.toLowerCase()}`;

function baseName(path: string) {
  return path.split(/[\\/]/).pop() ?? path;
}

function ruleLabel(r: AppRule) {
  if (r.label) return r.label;
  const b = baseName(r.value);
  return r.kind === "folder" ? b : b.replace(/\.exe$/i, "");
}

function AppIcon({ icon }: { icon?: string }) {
  return icon ? (
    <img className="app-icon" src={icon} alt="" />
  ) : (
    <span className="app-icon ph">
      <AppWindow size={16} />
    </span>
  );
}

function AddDialog({ onAdd, onClose, chosen }: { onAdd: (r: AppRule) => void; onClose: () => void; chosen: Set<string> }) {
  const [apps, setApps] = useState<AppInfo[] | null>(null);
  const [tab, setTab] = useState<"running" | "installed">("running");
  const [q, setQ] = useState("");
  useEffect(() => {
    call<AppInfo[]>("ui.apps")
      .then((a) => setApps(a ?? []))
      .catch(() => setApps([]));
  }, []);
  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (apps ?? [])
      .filter((a) => (tab === "running" ? a.running : true))
      .filter((a) => !needle || a.name.toLowerCase().includes(needle) || a.path.toLowerCase().includes(needle))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [apps, tab, q]);
  const browse = async (kind: "exe" | "folder") => {
    const r = await act<AppInfo | null>(kind === "exe" ? "ui.pickApp" : "ui.pickFolder");
    if (r?.path) {
      onAdd({ kind, value: r.path, label: r.name });
      onClose();
    }
  };
  return (
    <Modal
      wide
      title={t("apps.add")}
      onClose={onClose}
      actions={
        <>
          {inWails && (
            <>
              <button className="btn" onClick={() => browse("folder")}>
                <FolderOpen size={15} />
                {t("apps.addFolder")}
              </button>
              <button className="btn" onClick={() => browse("exe")}>
                <Search size={15} />
                {t("apps.browse")}
              </button>
            </>
          )}
          <span style={{ flex: 1 }} />
          <button className="btn ghost" onClick={onClose}>
            {t("common.close")}
          </button>
        </>
      }
    >
      <div className="row" style={{ marginBottom: 12 }}>
        <div className="search" style={{ flex: 1 }}>
          <Search size={16} />
          <input className="field" placeholder={t("configs.search")} value={q} onChange={(e) => setQ(e.target.value)} autoFocus />
        </div>
        <Segmented
          value={tab}
          onChange={setTab}
          options={[
            { value: "running", label: t("apps.running") },
            { value: "installed", label: t("apps.installed") },
          ]}
        />
      </div>
      <div className="list" style={{ maxHeight: 380, overflowY: "auto" }}>
        {apps === null ? (
          <div className="empty">
            <Spinner />
          </div>
        ) : list.length === 0 ? (
          <div className="muted small" style={{ padding: 12 }}>
            {t("apps.noneFound")}
          </div>
        ) : (
          list.map((a) => {
            const rule: AppRule = { kind: "exe", value: a.path, label: a.name };
            const has = chosen.has(key(rule));
            return (
              <div key={a.path} className="item compact">
                <AppIcon icon={a.icon} />
                <div className="grow">
                  <div className="title ellipsis">{a.name}</div>
                  <div className="meta ltr ellipsis">{a.path}</div>
                </div>
                <button className="btn sm" disabled={has} onClick={() => onAdd(rule)}>
                  {has ? t("apps.added") : <Plus size={14} />}
                </button>
              </div>
            );
          })
        )}
      </div>
    </Modal>
  );
}

export default function AppsPage() {
  const settings = useStore((s) => s.settings);
  const [adding, setAdding] = useState(false);
  const [icons, setIcons] = useState<Record<string, string>>({});
  useEffect(() => {
    call<AppInfo[]>("ui.apps")
      .then((a) => {
        const m: Record<string, string> = {};
        for (const x of a ?? []) if (x.icon) m[x.path.toLowerCase()] = m[baseName(x.path).toLowerCase()] = x.icon;
        setIcons(m);
      })
      .catch(() => {});
  }, []);
  if (!settings) return null;
  const split = settings.split;
  const chosen = new Set(split.apps.map(key));

  // Changes show at once and are saved in the background; each one starts
  // from the newest rules so quick clicks are not lost.
  const save = async (patch: (cur: Settings["split"]) => Partial<Settings["split"]>) => {
    const cur = getState().settings;
    if (!cur) return;
    const next = { ...cur.split, ...patch(cur.split) };
    setState({ settings: { ...cur, split: next } });
    const s = await saveSettings({ split: next });
    if (!s) loadSettings();
    else if (getState().status.state === "connected") toast(t("apps.applied"), "success", 2500);
  };
  const add = (rules: AppRule[]) =>
    save((cur) => {
      const apps = [...cur.apps];
      const seen = new Set(apps.map(key));
      for (const r of rules) if (!seen.has(key(r))) (apps.push(r), seen.add(key(r)));
      return { apps, mode: cur.mode === "off" ? "include" : cur.mode };
    });
  const addPreset = async (id: string) => {
    const rules = await act<AppRule[]>("presets.get", { preset: id });
    if (rules?.length) add(rules.map((r) => ({ ...r, preset: r.preset || id })));
  };
  const remove = (r: AppRule) => save((cur) => ({ apps: cur.apps.filter((x) => key(x) !== key(r)) }));
  const removePreset = (id: string) => save((cur) => ({ apps: cur.apps.filter((x) => x.preset !== id) }));
  const presetOn = (id: string) => split.apps.some((x) => x.preset === id);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("apps.title")}</h1>
          <p>{t("apps.hint")}</p>
        </div>
      </div>

      <Glass className="card col">
        <Segmented<SplitMode>
          block
          value={split.mode}
          onChange={(mode) => save(() => ({ mode }))}
          options={(["off", "include", "exclude"] as SplitMode[]).map((m) => ({ value: m, label: t(`apps.mode.${m}` as MessageKey) }))}
        />
        <div className="muted small">{t(`apps.mode.${split.mode}Hint` as MessageKey)}</div>
      </Glass>

      {split.mode !== "off" && (
        <>
          <Glass className="card">
            <h3>{t("apps.presets")}</h3>
            <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
              {presets.map((p) => {
                const on = presetOn(p.id);
                return (
                  <button
                    key={p.id}
                    className={`chip click ${on ? "on" : ""}`}
                    aria-pressed={on}
                    onClick={() => (on ? removePreset(p.id) : addPreset(p.id))}
                  >
                    {p.icon}
                    {t(`apps.preset.${p.id}` as MessageKey)}
                  </button>
                );
              })}
            </div>
          </Glass>

          <Glass className="card">
            <div className="row" style={{ marginBottom: 10 }}>
              <h3 style={{ margin: 0 }}>{t("apps.selected")}</h3>
              <span style={{ flex: 1 }} />
              <button className="btn sm primary" onClick={() => setAdding(true)}>
                <Plus size={14} />
                {t("apps.add")}
              </button>
            </div>
            {split.apps.length === 0 ? (
              <Empty icon={<AppWindow size={34} />} title={t("apps.none")} />
            ) : (
              <div className="list">
                {presets
                  .filter((p) => presetOn(p.id))
                  .map((p) => {
                    const rules = split.apps.filter((x) => x.preset === p.id);
                    const names = rules.map(ruleLabel);
                    return (
                      <div key={"preset:" + p.id} className="item compact">
                        <span className="app-icon ph">{p.icon}</span>
                        <div className="grow">
                          <div className="title ellipsis">{t(`apps.preset.${p.id}` as MessageKey)}</div>
                          <div className="meta">
                            <span className="ltr ellipsis" style={{ maxWidth: 520 }} title={names.join(", ")}>
                              {names.slice(0, 5).join(", ")}
                              {names.length > 5 ? ` +${names.length - 5}` : ""}
                            </span>
                          </div>
                        </div>
                        <span className="chip">{t("apps.programs", { n: rules.length })}</span>
                        <button className="btn ghost sm icon" aria-label={t("apps.remove")} title={t("apps.remove")} onClick={() => removePreset(p.id)}>
                          <Trash2 size={15} />
                        </button>
                      </div>
                    );
                  })}
                {split.apps.filter((r) => !r.preset).map((r) => (
                  <div key={key(r)} className="item compact">
                    {r.kind === "folder" ? (
                      <span className="app-icon ph">
                        <FolderOpen size={16} />
                      </span>
                    ) : (
                      <AppIcon icon={icons[r.value.toLowerCase()]} />
                    )}
                    <div className="grow">
                      <div className="title ellipsis">{ruleLabel(r)}</div>
                      <div className="meta">
                        <span className="ltr ellipsis" style={{ maxWidth: 380 }}>
                          {r.value}
                        </span>
                      </div>
                    </div>
                    <button className="btn ghost sm icon" aria-label={t("apps.remove")} title={t("apps.remove")} onClick={() => remove(r)}>
                      <Trash2 size={15} />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </Glass>
        </>
      )}

      <Glass className="card">
        <h3>{t("apps.iranTitle")}</h3>
        <div className="muted small" style={{ marginBottom: 6 }}>
          {t("apps.iranHint")}
        </div>
        <Setting label={t("apps.iranDomains")}>
          <Toggle on={split.bypassIranDomains} onChange={(v) => save(() => ({ bypassIranDomains: v }))} label={t("apps.iranDomains")} />
        </Setting>
        <Setting label={t("apps.iranIps")}>
          <Toggle on={split.bypassIranIps} onChange={(v) => save(() => ({ bypassIranIps: v }))} label={t("apps.iranIps")} />
        </Setting>
      </Glass>

      {adding && <AddDialog chosen={chosen} onClose={() => setAdding(false)} onAdd={(r) => add([r])} />}
    </div>
  );
}
