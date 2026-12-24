import { useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import type { Grade, Level, Protocol } from "../api/types";
import { digits, t } from "../i18n";
import { gradeColor, levelColors, levelName } from "../lib/levels";

export function Glass({ className = "", children, ...rest }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={`glass ${className}`} {...rest}>
      {children}
    </div>
  );
}

export function Toggle({ on, onChange, disabled, label }: { on: boolean; onChange: (v: boolean) => void; disabled?: boolean; label?: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      className={`toggle ${on ? "on" : ""}`}
      disabled={disabled}
      onClick={() => onChange(!on)}
    />
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  block,
}: {
  value: T;
  options: { value: T; label: ReactNode; icon?: ReactNode }[];
  onChange: (v: T) => void;
  block?: boolean;
}) {
  return (
    <div className={`seg ${block ? "block" : ""}`} role="tablist">
      {options.map((o) => (
        <button key={o.value} type="button" role="tab" aria-selected={value === o.value} className={value === o.value ? "on" : ""} onClick={() => onChange(o.value)}>
          {o.icon}
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Setting({ label, hint, children }: { label: ReactNode; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="setting">
      <div className="text">
        <div className="label">{label}</div>
        {hint && <div className="hint">{hint}</div>}
      </div>
      {children}
    </div>
  );
}

/** Open dialogs, the topmost last: Escape closes only that one. */
const openModals: object[] = [];

export function Modal({ title, onClose, children, actions, wide }: { title: ReactNode; onClose: () => void; children: ReactNode; actions?: ReactNode; wide?: boolean }) {
  const close = useRef(onClose);
  useEffect(() => {
    close.current = onClose;
  });
  useEffect(() => {
    const me = {};
    openModals.push(me);
    const k = (e: KeyboardEvent) => e.key === "Escape" && openModals.at(-1) === me && close.current();
    window.addEventListener("keydown", k);
    return () => {
      window.removeEventListener("keydown", k);
      openModals.splice(openModals.indexOf(me), 1);
    };
  }, []);
  return createPortal(
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="glass modal" role="dialog" aria-modal="true" style={wide ? { width: "min(720px, calc(100vw - 40px))" } : undefined}>
        <h2>{title}</h2>
        {children}
        {actions && <div className="actions">{actions}</div>}
      </div>
    </div>,
    document.body,
  );
}

export function Confirm({ text, onYes, onClose, danger }: { text: ReactNode; onYes: () => void; onClose: () => void; danger?: boolean }) {
  return (
    <Modal
      title={text}
      onClose={onClose}
      actions={
        <>
          <button className="btn ghost" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button
            className={`btn ${danger ? "danger" : "primary"}`}
            onClick={() => {
              onYes();
              onClose();
            }}
          >
            {t("common.ok")}
          </button>
        </>
      }
    >
      {null}
    </Modal>
  );
}

/** A small popup menu anchored to its trigger. */
export function MenuButton({ trigger, items }: { trigger: ReactNode; items: { label: string; icon?: ReactNode; onClick: () => void; danger?: boolean }[] }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [open]);
  return (
    <div ref={ref} style={{ position: "relative" }}>
      <button className="btn ghost icon sm" onClick={() => setOpen((o) => !o)} title={t("common.more")} aria-label={t("common.more")} aria-haspopup="menu" aria-expanded={open}>
        {trigger}
      </button>
      {open && (
        <div className="glass menu" role="menu" style={{ insetInlineEnd: 0, top: 34 }}>
          {items.map((it) => (
            <button
              key={it.label}
              role="menuitem"
              className={it.danger ? "danger" : ""}
              onClick={() => {
                setOpen(false);
                it.onClick();
              }}
            >
              {it.icon}
              {it.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function ProtoBadge({ p }: { p?: Protocol }) {
  if (!p) return null;
  const name = p === "amneziawg" ? "AWG" : p === "wireguard" ? "WG" : "OVPN";
  return <span className={`proto ${p}`}>{name}</span>;
}

export function GradeBadge({ grade, ms }: { grade?: Grade; ms?: number }) {
  if (!grade) return <span className="chip">{t("configs.untested")}</span>;
  return (
    <span className="chip">
      <i className="dot" style={{ background: gradeColor(grade) }} />
      {t(`grade.${grade}`)}
      {ms !== undefined && grade !== "unreachable" && <b className="num">{fmtMsShort(ms)}</b>}
    </span>
  );
}

function fmtMsShort(v: number) {
  return `${digits(Math.round(v))} ms`;
}

export function LevelDot({ level, size = 9 }: { level?: Level | null; size?: number }) {
  const c = level === undefined || level === null ? "var(--ink-3)" : levelColors[level];
  return <i className="dot" style={{ background: c, width: size, height: size }} title={level != null ? levelName(level) : undefined} />;
}

export function Spinner({ size = 16 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" style={{ animation: "spin 0.9s linear infinite" }} aria-hidden>
      <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M21 12a9 9 0 0 0-9-9" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

export function Empty({ icon, title, children }: { icon?: ReactNode; title: ReactNode; children?: ReactNode }) {
  return (
    <div className="empty">
      {icon}
      <div style={{ fontWeight: 600, color: "var(--ink-2)" }}>{title}</div>
      {children}
    </div>
  );
}

/** First letters for a config avatar. */
export function initials(name: string) {
  const parts = name.replace(/[^\p{L}\p{N} ]/gu, " ").trim().split(/\s+/);
  const s = parts.length > 1 ? parts[0][0] + parts[1][0] : (parts[0] ?? "?").slice(0, 2);
  return s.toUpperCase();
}

/** A stable gradient per name, from deep greens (white initials stay readable). */
export function avatarStyle(name: string): React.CSSProperties {
  const pairs = [
    ["#15803d", "#0f766e"],
    ["#166534", "#4d7c0f"],
    ["#0f766e", "#15803d"],
    ["#047857", "#0e7490"],
    ["#3f6212", "#15803d"],
  ];
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const [a, b] = pairs[h % pairs.length];
  return { background: `linear-gradient(135deg, ${a}, ${b})` };
}
