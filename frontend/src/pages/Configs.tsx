import { Download, FlaskConical, KeyRound, MoreVertical, Pencil, Plus, Search, Star, Trash2, Type, Layers, Power } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { Profile } from "../api/types";
import { ImportDialog } from "../components/Dialogs";
import { Confirm, Empty, Glass, GradeBadge, LevelDot, MenuButton, Modal, ProtoBadge, Segmented, Spinner, avatarStyle, initials } from "../components/ui";
import { inWails } from "../api/transport";
import { problemText, t } from "../i18n";
import { bytes, ms as fmtMs } from "../lib/format";
import { act, connect, credentialsFor, disconnect, setState, toast, useStore } from "../store";

function RenameDialog({ p, onClose }: { p: Profile; onClose: () => void }) {
  const [name, setName] = useState(p.name);
  return (
    <Modal
      title={t("configs.rename")}
      onClose={onClose}
      actions={
        <>
          <button className="btn ghost" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button
            className="btn primary"
            disabled={!name.trim()}
            onClick={async () => {
              await act("profiles.update", { id: p.id, name: name.trim() });
              onClose();
            }}
          >
            {t("common.save")}
          </button>
        </>
      }
    >
      <input className="field" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
    </Modal>
  );
}

function EditDialog({ p, onClose }: { p: Profile; onClose: () => void }) {
  const [text, setText] = useState<string | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    act<{ text: string }>("profiles.get", { id: p.id }).then((r) => setText(r?.text ?? ""));
  }, [p.id]);
  return (
    <Modal
      wide
      title={`${t("configs.edit")}: ${p.name}`}
      onClose={onClose}
      actions={
        <>
          <button className="btn ghost" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button
            className="btn primary"
            disabled={!text}
            onClick={async () => {
              const v = await act<{ ok: boolean; error?: string }>("profiles.validate", { text });
              if (!v?.ok) {
                setErr(v?.error ?? t("err.config_invalid"));
                return;
              }
              if (await act("profiles.updateConfig", { id: p.id, text })) onClose();
            }}
          >
            {t("common.save")}
          </button>
        </>
      }
    >
      {text === null ? <Spinner /> : <textarea className="field" style={{ minHeight: 320 }} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />}
      {err && <div style={{ color: "var(--bad)", marginTop: 8 }}>{err}</div>}
    </Modal>
  );
}

async function exportProfile(p: Profile) {
  const files = await act<Record<string, string>>("profiles.export", { ids: [p.id] });
  if (!files) return;
  for (const [name, text] of Object.entries(files)) {
    if (inWails) {
      await act("ui.saveFile", { name, text });
    } else {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
      a.download = name;
      a.click();
      URL.revokeObjectURL(a.href);
    }
  }
}

function Row({ p, rank }: { p: Profile; rank?: number }) {
  const status = useStore((s) => s.status);
  const q = useStore((s) => s.quality[p.id]);
  const [dlg, setDlg] = useState<"rename" | "edit" | "delete" | null>(null);
  const active = status.profileId === p.id && status.state !== "disconnected";
  const quota = p.quota && p.quota.limitBytes > 0 ? p.quota : undefined;
  return (
    <div className={`item ${active && status.state === "connected" ? "active" : ""}`}>
      {rank !== undefined && <span className={`rank ${rank === 1 ? "first" : ""}`}>{rank}</span>}
      <span className="avatar" style={avatarStyle(p.name)}>
        {initials(p.name)}
      </span>
      <div className="grow">
        <div className="row" style={{ gap: 8 }}>
          <span className="title ellipsis">{p.name}</span>
          {p.favorite && <Star size={13} fill="var(--warn)" color="var(--warn)" />}
        </div>
        <div className="meta">
          <ProtoBadge p={p.protocol} />
          <span className="ltr ellipsis" style={{ maxWidth: 200 }}>
            {p.server}
          </span>
          <span>
            {t("configs.today")}: <b className="num">{bytes(p.today)}</b>
          </span>
          <span>
            {t("configs.month")}: <b className="num">{bytes(p.month)}</b>
          </span>
          {quota && (
            <span>
              {t("configs.quota")}: <b className="num">{t("configs.quotaLeft", { left: bytes(Math.max(0, quota.limitBytes - (p.quotaUsed ?? 0))), limit: bytes(quota.limitBytes) })}</b>
            </span>
          )}
          {p.needsCredentials && (
            <span className="row" style={{ gap: 4, color: "var(--warn)" }}>
              <KeyRound size={12} />
              {t("configs.needsLogin")}
            </span>
          )}
          {q && !q.ok && problemText(q.errorCode) && !(p.needsCredentials && q.errorCode === "credentials_required") && (
            <span style={{ color: "var(--warn)" }}>{problemText(q.errorCode)}</span>
          )}
        </div>
      </div>
      {q?.server?.ok && (
        <div className="metric" title={t("home.serverPing")}>
          <div className="v num row" style={{ justifyContent: "center", gap: 6 }}>
            <LevelDot level={q.serverLevel ?? null} />
            {fmtMs(q.server.ms)}
            <small>ms</small>
          </div>
          <div className="k">{t("monitor.server")}</div>
        </div>
      )}
      <GradeBadge grade={q?.quality?.grade} ms={q?.quality?.ms} />
      {active ? (
        <button className="btn sm" onClick={disconnect}>
          <Power size={14} />
          {t(`state.${status.state}`)}
        </button>
      ) : (
        <button className="btn sm primary" onClick={() => connect(p.id)}>
          {t("configs.connect")}
        </button>
      )}
      <MenuButton
        trigger={<MoreVertical size={17} />}
        items={[
          { label: t("configs.favorite"), icon: <Star size={15} />, onClick: () => act("profiles.update", { id: p.id, favorite: !p.favorite }) },
          { label: t("configs.rename"), icon: <Type size={15} />, onClick: () => setDlg("rename") },
          { label: t("configs.edit"), icon: <Pencil size={15} />, onClick: () => setDlg("edit") },
          ...(p.protocol === "openvpn"
            ? [{ label: t("login.title", { name: "" }).trim(), icon: <KeyRound size={15} />, onClick: () => ((credentialsFor.value = p), setState({})) }]
            : []),
          { label: t("configs.share"), icon: <Download size={15} />, onClick: () => exportProfile(p) },
          { label: t("configs.delete"), icon: <Trash2 size={15} />, onClick: () => setDlg("delete"), danger: true },
        ]}
      />
      {dlg === "rename" && <RenameDialog p={p} onClose={() => setDlg(null)} />}
      {dlg === "edit" && <EditDialog p={p} onClose={() => setDlg(null)} />}
      {dlg === "delete" && <Confirm danger text={t("configs.deleteConfirm", { name: p.name })} onClose={() => setDlg(null)} onYes={() => act("profiles.delete", { ids: [p.id] })} />}
    </div>
  );
}

export default function ConfigsPage() {
  const profiles = useStore((s) => s.profiles);
  const quality = useStore((s) => s.quality);
  const probing = useStore((s) => s.probing);
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<"best" | "order">("best");
  const [adding, setAdding] = useState(false);
  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    let l = profiles.filter((p) => !needle || p.name.toLowerCase().includes(needle) || p.server.toLowerCase().includes(needle));
    if (sort === "best") {
      l = [...l].sort((a, b) => {
        if (!!a.favorite !== !!b.favorite) return a.favorite ? -1 : 1;
        const qa = quality[a.id]?.quality, qb = quality[b.id]?.quality;
        if (qa?.ok && qb?.ok) return qa.score - qb.score;
        if (qa?.ok) return -1;
        if (qb?.ok) return 1;
        return a.order - b.order;
      });
    }
    return l;
  }, [profiles, quality, q, sort]);
  const tested = sort === "best" && list.some((p) => quality[p.id]?.quality?.ok);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("configs.title")}</h1>
        </div>
        <span className="spacer" />
        <button className="btn" disabled={probing || !profiles.length} onClick={() => act("probe.run", { ids: [] }).then(() => toast(t("configs.testing")))}>
          {probing ? <Spinner /> : <FlaskConical size={16} />}
          {probing ? t("configs.testing") : t("configs.testAll")}
        </button>
        <button className="btn primary" onClick={() => setAdding(true)}>
          <Plus size={16} />
          {t("configs.add")}
        </button>
      </div>
      {profiles.length > 0 && (
        <div className="row">
          <div className="search" style={{ flex: 1 }}>
            <Search size={16} />
            <input className="field" placeholder={t("configs.search")} value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Segmented
            value={sort}
            onChange={setSort}
            options={[
              { value: "best", label: t("configs.sortBest") },
              { value: "order", label: t("configs.sortOrder") },
            ]}
          />
        </div>
      )}
      {profiles.length === 0 ? (
        <Glass className="card">
          <Empty icon={<Layers size={40} />} title={t("configs.empty")}>
            <div className="small">{t("home.addHint")}</div>
          </Empty>
        </Glass>
      ) : (
        <div className="list">
          {list.map((p, i) => (
            <Row key={p.id} p={p} rank={tested ? i + 1 : undefined} />
          ))}
        </div>
      )}
      {adding && <ImportDialog onClose={() => setAdding(false)} />}
    </div>
  );
}
