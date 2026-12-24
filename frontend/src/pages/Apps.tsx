import { AppWindow, FolderOpen, Gamepad2, Globe, MessageCircle, Plus, Send, Trash2, Users } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import type { AppInfo, AppRule, Settings, SplitMode } from "../api/types";
import { call } from "../api/transport";
import { AppIcon, AppPicker, ruleLabel } from "../components/AppPicker";
import { Empty, Glass, Modal, Segmented, Setting, Toggle } from "../components/ui";
import { isolate, type MessageKey, t } from "../i18n";
import { baseName, ruleKey as key } from "../lib/apps";
import { gameForPick } from "../lib/games";
import { act, getState, loadSettings, saveSettings, setState, toast, useStore } from "../store";

const presets: { id: string; icon: ReactNode }[] = [
  { id: "games", icon: <Gamepad2 size={15} /> },
  { id: "discord", icon: <MessageCircle size={15} /> },
  { id: "browsers", icon: <Globe size={15} /> },
  { id: "telegram", icon: <Send size={15} /> },
  { id: "social", icon: <Users size={15} /> },
];

export default function AppsPage() {
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("apps.title")}</h1>
          <p>{t("apps.hint")}</p>
        </div>
      </div>
      <SplitTunnel />
    </div>
  );
}

/** The same page as a dialog, to reach it from the home page. */
export function SplitTunnelDialog({ onClose }: { onClose: () => void }) {
  return (
    <Modal
      wide
      title={t("apps.title")}
      onClose={onClose}
      actions={
        <button className="btn" onClick={onClose}>
          {t("common.close")}
        </button>
      }
    >
      <div className="modal-page">
        <SplitTunnel />
      </div>
    </Modal>
  );
}

function SplitTunnel() {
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

  // Changes show at once and are saved in the background; each one starts
  // from the newest rules so quick clicks are not lost.
  const save = async (patch: (cur: Settings["split"]) => Partial<Settings["split"]>, more: Partial<Settings> = {}) => {
    const cur = getState().settings;
    if (!cur) return;
    const next = { ...cur.split, ...patch(cur.split) };
    setState({ settings: { ...cur, ...more, split: next } });
    const s = await saveSettings({ split: next, ...more });
    if (!s) loadSettings();
    else if (getState().status.state === "connected") toast(t("apps.applied"), "success", 2500);
  };
  const add = (rules: AppRule[], more?: Partial<Settings>) =>
    save((cur) => {
      const apps = [...cur.apps];
      const seen = new Set(apps.map(key));
      for (const r of rules) if (!seen.has(key(r))) (apps.push(r), seen.add(key(r)));
      return { apps, mode: cur.mode === "off" ? "include" : cur.mode };
    }, more);
  // In gaming mode, picking a known game also picks its servers for the ping
  // test, unless the current one's game was picked before.
  const pick = (r: AppRule) => {
    const cur = getState().settings;
    const game = cur?.mode === "gaming" ? gameForPick(getState().games?.games ?? [], cur.split.apps, r, cur.gaming.gameId) : undefined;
    add([r], cur && game ? { gaming: { ...cur.gaming, gameId: game.id, regionId: "" } } : {});
  };
  const addPreset = async (id: string) => {
    const rules = await act<AppRule[]>("presets.get", { preset: id });
    if (rules?.length) add(rules.map((r) => ({ ...r, preset: r.preset || id })));
  };
  const remove = (r: AppRule) => save((cur) => ({ apps: cur.apps.filter((x) => key(x) !== key(r)) }));
  const removePreset = (id: string) => save((cur) => ({ apps: cur.apps.filter((x) => x.preset !== id) }));
  const presetOn = (id: string) => split.apps.some((x) => x.preset === id);

  return (
    <>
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
                {split.apps.filter((r) => !presets.some((p) => p.id === r.preset)).map((r) => (
                  <div key={key(r)} className="item compact">
                    {r.kind === "folder" ? (
                      <span className="app-icon ph">
                        <FolderOpen size={16} />
                      </span>
                    ) : (
                      <AppIcon icon={icons[r.value.toLowerCase()]} />
                    )}
                    <div className="grow">
                      <div className="title ellipsis">{isolate(ruleLabel(r))}</div>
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

      {adding && <AppPicker chosen={split.apps} onClose={() => setAdding(false)} onAdd={pick} />}
    </>
  );
}
