import { BarChart3, Gamepad2, Home, Layers, Minus, Radar, Settings as Cog, Shapes, X, AlertTriangle, CheckCircle2, Info } from "lucide-react";
import { useEffect, useRef } from "react";
import { inWails, wails } from "../api/transport";
import { t } from "../i18n";
import { act, go, importFiles, setState, useStore, type Page } from "../store";
import logoUrl from "../assets/logo.png";

export function Logo({ size = 20 }: { size?: number }) {
  return <img className="logo" src={logoUrl} width={size} height={size} alt="" aria-hidden draggable={false} />;
}

export function TitleBar() {
  return (
    <header className="titlebar">
      <Logo />
      <span>{t("app.name")}</span>
      <span className="spacer" />
      {inWails && (
        <>
          <button className="winbtn" title={t("common.minimize")} aria-label={t("common.minimize")} onClick={() => wails().then((rt) => rt.Window.Minimise())}>
            <Minus size={16} />
          </button>
          <button className="winbtn close" title={t("common.hide")} aria-label={t("common.hide")} onClick={() => wails().then((rt) => rt.Window.Hide())}>
            <X size={16} />
          </button>
        </>
      )}
    </header>
  );
}

const nav: { page: Page; icon: typeof Home; key: Parameters<typeof t>[0] }[] = [
  { page: "home", icon: Home, key: "nav.home" },
  { page: "configs", icon: Layers, key: "nav.configs" },
  { page: "games", icon: Gamepad2, key: "nav.games" },
  { page: "monitor", icon: Radar, key: "nav.monitor" },
  { page: "usage", icon: BarChart3, key: "nav.usage" },
  { page: "apps", icon: Shapes, key: "nav.apps" },
  { page: "settings", icon: Cog, key: "nav.settings" },
];

export const stateColor: Record<string, string> = {
  connected: "var(--ok)",
  connecting: "var(--warn)",
  reconnecting: "var(--warn)",
  disconnecting: "var(--warn)",
  error: "var(--bad)",
  disconnected: "var(--ink-3)",
};

export function Sidebar() {
  const page = useStore((s) => s.page);
  const status = useStore((s) => s.status);
  return (
    <nav className="glass sidebar" aria-label="main">
      {nav.map(({ page: p, icon: Icon, key }) => (
        <button key={p} className={`nav-item ${page === p ? "active" : ""}`} onClick={() => go(p)} aria-current={page === p ? "page" : undefined}>
          <Icon size={19} strokeWidth={1.9} />
          <span>{t(key)}</span>
        </button>
      ))}
      <div className="grow" />
      <div className="side-status">
        <i className="dot" style={{ background: stateColor[status.state] }} />
        <span className="ellipsis">{status.state === "connected" && status.profileName ? status.profileName : t(`state.${status.state}`)}</span>
      </div>
    </nav>
  );
}

export function Toasts() {
  const toasts = useStore((s) => s.toasts);
  return (
    <div className="toasts" role="status" aria-live="polite">
      {toasts.map((x) => (
        <div key={x.id} className="glass toast">
          {x.kind === "error" ? <AlertTriangle size={17} color="var(--bad)" /> : x.kind === "success" ? <CheckCircle2 size={17} color="var(--ok)" /> : <Info size={17} color="var(--cyan)" />}
          <span>{x.text}</span>
        </div>
      ))}
    </div>
  );
}

/** Files dropped anywhere on the window are imported. */
export function DropZone() {
  const dragging = useStore((s) => s.dragging);
  const depth = useRef(0);
  useEffect(() => {
    const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer?.types ?? []).includes("Files");
    const enter = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth.current++;
      setState({ dragging: true });
    };
    const over = (e: DragEvent) => {
      if (hasFiles(e)) e.preventDefault();
    };
    const leave = () => {
      depth.current = Math.max(0, depth.current - 1);
      if (depth.current === 0) setState({ dragging: false });
    };
    const drop = (e: DragEvent) => {
      e.preventDefault();
      depth.current = 0;
      setState({ dragging: false });
      const files = Array.from(e.dataTransfer?.files ?? []);
      if (files.length) importFiles(files);
    };
    window.addEventListener("dragenter", enter);
    window.addEventListener("dragover", over);
    window.addEventListener("dragleave", leave);
    window.addEventListener("drop", drop);
    return () => {
      window.removeEventListener("dragenter", enter);
      window.removeEventListener("dragover", over);
      window.removeEventListener("dragleave", leave);
      window.removeEventListener("drop", drop);
    };
  }, []);
  return dragging ? <div className="drop-overlay">{t("import.drop")}</div> : null;
}

export function ServiceBanner() {
  const up = useStore((s) => s.serviceUp);
  if (up !== false) return null;
  return (
    <div className="glass banner" role="alert">
      <AlertTriangle color="var(--bad)" />
      <div style={{ flex: 1 }}>
        <div style={{ fontWeight: 700 }}>{t("service.down")}</div>
        <div className="muted small">{t("service.downHint")}</div>
      </div>
      {inWails && (
        <button className="btn primary" onClick={() => act("ui.repairService")}>
          {t("service.repair")}
        </button>
      )}
    </div>
  );
}
