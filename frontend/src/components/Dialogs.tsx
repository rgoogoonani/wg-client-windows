import { ClipboardPaste, FileUp, KeyRound } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { Profile } from "../api/types";
import { t } from "../i18n";
import { act, getState, importFiles, importText, setState, useStore } from "../store";
import { Modal, Spinner } from "./ui";

export function ImportDialog({ onClose }: { onClose: () => void }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const run = async (fn: () => Promise<boolean>) => {
    setBusy(true);
    const ok = await fn();
    setBusy(false);
    if (ok) onClose();
  };
  return (
    <Modal title={t("import.title")} onClose={onClose}>
      <div className="col" style={{ gap: 14 }}>
        <button className="glass card" style={{ cursor: "pointer", textAlign: "start", display: "flex", gap: 14, alignItems: "center" }} onClick={() => input.current?.click()} disabled={busy}>
          <span className="avatar">
            <FileUp size={20} />
          </span>
          <span>
            <b>{t("import.files")}</b>
            <div className="muted small">{t("import.filesHint")}</div>
          </span>
        </button>
        <input
          ref={input}
          type="file"
          multiple
          accept=".conf,.ovpn,.txt,.zip,.json"
          hidden
          onChange={(e) => {
            const files = Array.from(e.target.files ?? []);
            e.target.value = "";
            if (files.length) run(() => importFiles(files));
          }}
        />
        <div>
          <div className="row" style={{ marginBottom: 8 }}>
            <ClipboardPaste size={16} />
            <b>{t("import.paste")}</b>
            <span className="muted small">{t("import.pasteHint")}</span>
          </div>
          <textarea className="field" value={text} onChange={(e) => setText(e.target.value)} placeholder="[Interface] … / vpn://… / https://…" />
        </div>
      </div>
      <div className="actions">
        <button className="btn ghost" onClick={onClose}>
          {t("common.cancel")}
        </button>
        <button className="btn primary" disabled={!text.trim() || busy} onClick={() => run(() => importText(text))}>
          {t("import.add")}
        </button>
      </div>
    </Modal>
  );
}

/** Asks for what an OpenVPN config needs to sign in, then connects. */
export function LoginDialog() {
  const p = useStore((s) => s.login);
  return p && <Login key={p.id} p={p} />;
}

function Login({ p }: { p: Profile }) {
  const [asks, setAsks] = useState<{ login: boolean; key: boolean } | null>(null);
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [keyPass, setKeyPass] = useState("");
  const close = () => setState({ login: null });
  useEffect(() => {
    let live = true;
    act<{ username?: string; asksLogin?: boolean; asksKeyPassword?: boolean }>("profiles.get", { id: p.id }).then((r) => {
      if (!live) return;
      setUser(r?.username ?? "");
      setAsks({ login: !!r?.asksLogin || !r?.asksKeyPassword, key: !!r?.asksKeyPassword });
    });
    return () => {
      live = false;
    };
  }, [p.id]);
  const ready = !!asks && (!asks.login || (!!user && !!pass)) && (!asks.key || asks.login || !!keyPass);
  const save = async () => {
    if (!ready) return;
    const ok = await act("profiles.setCredentials", { id: p.id, username: user, password: pass, keyPassword: keyPass });
    if (ok === undefined) return;
    close();
    // A running connection takes the new login over by itself.
    const st = getState().status;
    if (st.profileId !== p.id || st.state === "disconnected" || st.state === "error") act("tunnel.connect", { id: p.id });
  };
  const field = (label: string, value: string, set: (v: string) => void, secret: boolean, focus = false) => (
    <label className="col" style={{ gap: 6 }}>
      <span className="small muted">{label}</span>
      <input className="field ltr" type={secret ? "password" : "text"} value={value} onChange={(e) => set(e.target.value)} onKeyDown={(e) => e.key === "Enter" && save()} autoFocus={focus} />
    </label>
  );
  return (
    <Modal
      title={
        <span className="row">
          <KeyRound size={18} />
          {t("login.title", { name: p.name })}
        </span>
      }
      onClose={close}
      actions={
        <>
          <button className="btn ghost" onClick={close}>
            {t("common.cancel")}
          </button>
          <button className="btn primary" disabled={!ready} onClick={save}>
            {t("login.save")}
          </button>
        </>
      }
    >
      {!asks ? (
        <Spinner />
      ) : (
        <div className="col">
          {asks.login && field(t("login.username"), user, setUser, false, !user)}
          {asks.login && field(t("login.password"), pass, setPass, true, !!user)}
          {asks.key && field(t("login.keyPassword"), keyPass, setKeyPass, true, !asks.login)}
        </div>
      )}
    </Modal>
  );
}
