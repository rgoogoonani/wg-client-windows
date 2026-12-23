import { AppWindow, FolderOpen, Plus, Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { AppInfo, AppRule } from "../api/types";
import { call, inWails } from "../api/transport";
import { isolate, t } from "../i18n";
import { act } from "../store";
import { Modal, Segmented, Spinner } from "./ui";

export const ruleKey = (r: AppRule) => `${r.kind}:${r.value.toLowerCase()}`;

export function baseName(path: string) {
  return path.split(/[\\/]/).pop() ?? path;
}

export function ruleLabel(r: AppRule) {
  if (r.label) return r.label;
  const b = baseName(r.value);
  return r.kind === "folder" ? b : b.replace(/\.exe$/i, "");
}

export function AppIcon({ icon }: { icon?: string }) {
  return icon ? (
    <img className="app-icon" src={icon} alt="" />
  ) : (
    <span className="app-icon ph">
      <AppWindow size={16} />
    </span>
  );
}

/** Picks programs from the running or installed list, or a file or folder. */
export function AppPicker({
  onAdd,
  onClose,
  chosen,
  title,
  initialTab = "running",
  folders = true,
  single = false,
}: {
  onAdd: (r: AppRule) => void;
  onClose: () => void;
  chosen: Set<string>;
  title?: string;
  initialTab?: "running" | "installed";
  folders?: boolean;
  /** Close after the first pick. */
  single?: boolean;
}) {
  const [apps, setApps] = useState<AppInfo[] | null>(null);
  const [tab, setTab] = useState<"running" | "installed">(initialTab);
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
      title={title ?? t("apps.add")}
      onClose={onClose}
      actions={
        <>
          {inWails && (
            <>
              {folders && (
                <button className="btn" onClick={() => browse("folder")}>
                  <FolderOpen size={15} />
                  {t("apps.addFolder")}
                </button>
              )}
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
            const rule: AppRule = { kind: a.kind ?? "exe", value: a.path, label: a.name };
            const has = chosen.has(ruleKey(rule));
            return (
              <div key={a.path} className="item compact">
                <AppIcon icon={a.icon} />
                <div className="grow">
                  <div className="title ellipsis">{isolate(a.name)}</div>
                  <div className="meta ltr ellipsis">{a.path}</div>
                </div>
                <button
                  className="btn sm"
                  disabled={has}
                  onClick={() => {
                    onAdd(rule);
                    if (single) onClose();
                  }}
                >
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

