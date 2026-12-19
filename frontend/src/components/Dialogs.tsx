import { ClipboardPaste, FileUp, KeyRound } from "lucide-react";
import { useRef, useState } from "react";
import { t } from "../i18n";
import { act, credentialsFor, importFiles, importText, setState, useStore } from "../store";
import { Modal } from "./ui";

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

/** Asks for an OpenVPN username / password, then connects. */
export function LoginDialog() {
  useStore((s) => s.status); // re-render with the store
  const p = credentialsFor.value;
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  if (!p) return null;
  const close = () => {
    credentialsFor.value = null;
    setState({});
  };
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
          <button
            className="btn primary"
            disabled={!user || !pass}
            onClick={async () => {
              const ok = await act("profiles.setCredentials", { id: p.id, username: user, password: pass, keyPassword: "" });
              if (ok !== undefined) {
                close();
                act("tunnel.connect", { id: p.id });
              }
            }}
          >
            {t("login.save")}
          </button>
        </>
      }
    >
      <div className="col">
        <label className="col" style={{ gap: 6 }}>
          <span className="small muted">{t("login.username")}</span>
          <input className="field ltr" value={user} onChange={(e) => setUser(e.target.value)} autoFocus />
        </label>
        <label className="col" style={{ gap: 6 }}>
          <span className="small muted">{t("login.password")}</span>
          <input className="field ltr" type="password" value={pass} onChange={(e) => setPass(e.target.value)} />
        </label>
      </div>
    </Modal>
  );
}
