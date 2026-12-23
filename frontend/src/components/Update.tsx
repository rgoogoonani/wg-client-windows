import { ArrowUpCircle, Download, ExternalLink, Sparkles, X } from "lucide-react";
import { useState } from "react";
import type { UpdateInfo } from "../api/types";
import { errorText, lang, t, version } from "../i18n";
import { bytes, pct } from "../lib/format";
import { releaseNotes } from "../lib/notes";
import { act, installUpdate, openURL, setState, useStore } from "../store";
import { Glass, Modal, Spinner } from "./ui";

function Notes({ info, onClose }: { info: UpdateInfo; onClose: () => void }) {
  return (
    <Modal
      title={t("update.newsOf", { v: version(info.latest) })}
      onClose={onClose}
      actions={
        <button className="btn ghost" onClick={onClose}>
          {t("common.close")}
        </button>
      }
    >
      <div className="notes">
        {releaseNotes(info.notes ?? "", lang()).map((b, i) =>
          b.kind === "heading" ? (
            <h4 key={i} dir="auto">
              {b.text}
            </h4>
          ) : (
            <p key={i} dir="auto" className={b.kind === "item" ? "note-item" : undefined}>
              {b.text}
            </p>
          ),
        )}
      </div>
    </Modal>
  );
}

/** What can be done about a newer version, and how far that is. */
export function UpdateActions({ info, onLater }: { info: UpdateInfo; onLater?: () => void }) {
  const st = useStore((s) => s.updateState);
  const connected = useStore((s) => s.status.state === "connected");
  const [notes, setNotes] = useState(false);
  if (st.phase === "downloading") {
    const share = st.total ? Math.min(1, (st.done ?? 0) / st.total) : 0;
    return (
      <div className="col" style={{ gap: 8 }}>
        <div className="progress" role="progressbar" aria-label={t("update.downloading")} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(share * 100)}>
          <i style={{ width: `${share * 100}%` }} />
        </div>
        <div className="row small">
          <span className="muted num" style={{ flex: 1 }}>
            {t("update.downloading")}
            {!!st.total && ` ${pct(Math.round(share * 100))} (${bytes(st.total)})`}
          </span>
          <button className="btn sm ghost" onClick={() => act("ui.cancelUpdate")}>
            <X size={14} />
            {t("common.cancel")}
          </button>
        </div>
      </div>
    );
  }
  if (st.phase === "starting") {
    return (
      <div className="row small">
        <Spinner size={14} />
        <span>{t("update.starting")}</span>
      </div>
    );
  }
  const failed = st.phase === "failed";
  return (
    <div className="col" style={{ gap: 8 }}>
      {failed ? <div className="small error-text" title={st.detail}>{errorText(st.error)}</div> : connected && <div className="muted small">{t("update.reconnects")}</div>}
      <div className="row" style={{ flexWrap: "wrap" }}>
        {info.asset && (
          <button className="btn sm primary" onClick={installUpdate}>
            <Download size={14} />
            {t(failed ? "common.retry" : "update.install")}
          </button>
        )}
        {(failed || !info.asset) && (
          <button className="btn sm" onClick={() => openURL(info.url)}>
            <ExternalLink size={14} />
            {t("update.page")}
          </button>
        )}
        {!!info.notes && (
          <button className="btn sm ghost" onClick={() => setNotes(true)}>
            <Sparkles size={14} />
            {t("update.news")}
          </button>
        )}
        {onLater && (
          <button className="btn sm ghost" onClick={onLater}>
            {t("update.later")}
          </button>
        )}
      </div>
      {notes && <Notes info={info} onClose={() => setNotes(false)} />}
    </div>
  );
}

/** Tells about a newer version on the home page, until "later". */
export function UpdateCard() {
  const info = useStore((s) => s.update);
  const later = useStore((s) => s.updateLater);
  const busy = useStore((s) => !!s.updateState.phase);
  if (!info?.newer || (later === info.latest && !busy)) return null;
  return (
    <Glass className="card update-card">
      <ArrowUpCircle size={26} color="var(--accent-2)" style={{ flex: "none" }} />
      <div className="grow col" style={{ gap: 8 }}>
        <div style={{ fontWeight: 700 }}>{t("update.title", { v: version(info.latest) })}</div>
        <UpdateActions info={info} onLater={() => setState({ updateLater: info.latest })} />
      </div>
    </Glass>
  );
}
