import { Download, FlaskConical, Gauge, KeyRound, MoreVertical, Pencil, Plus, Search, Star, Trash2, Type, Layers, Power } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { Profile } from "../api/types";
import { ImportDialog } from "../components/Dialogs";
import { Confirm, Empty, Glass, GradeBadge, LevelDot, MenuButton, Modal, ProtoBadge, Segmented, Spinner, avatarStyle, initials } from "../components/ui";
import { inWails } from "../api/transport";
import { digits, isolate, problemText, t } from "../i18n";
import { bytes, ms as fmtMs, parseNumber } from "../lib/format";
import { act, connect, disconnect, setState, toast, useStore } from "../store";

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
      title={`${t("configs.edit")}: ${isolate(p.name)}`}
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

const GB = 1024 ** 3;

/** The data limit the user bought: a notice comes before it is used up. */
function QuotaDialog({ p, onClose }: { p: Profile; onClose: () => void }) {
  const [amount, setAmount] = useState(p.quota?.limitBytes ? String(Math.round((p.quota.limitBytes / GB) * 100) / 100) : "");
  const [period, setPeriod] = useState<"month" | "total">(p.quota?.period ?? "month");
  const [day, setDay] = useState(p.quota?.resetDay || 1);
  const gb = parseNumber(amount);
  const save = async (quota: Partial<Profile> | { noQuota: true }) => {
    if (await act("profiles.update", { id: p.id, ...quota })) onClose();
  };
  return (
    <Modal
      title={`${t("configs.quota")}: ${isolate(p.name)}`}
      onClose={onClose}
      actions={
        <>
          {p.quota && (
            <button className="btn ghost" onClick={() => save({ noQuota: true })}>
              {t("configs.quotaRemove")}
            </button>
          )}
          <span style={{ flex: 1 }} />
          <button className="btn ghost" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button className="btn primary" disabled={!(gb > 0)} onClick={() => save({ quota: { limitBytes: Math.round(gb * GB), period, resetDay: day } })}>
            {t("common.save")}
          </button>
        </>
      }
    >
      <div className="col">
        <label className="col" style={{ gap: 6 }}>
          <span className="small muted">{t("configs.quotaAmount")}</span>
          <input className="field ltr num" inputMode="decimal" value={amount} onChange={(e) => setAmount(e.target.value)} autoFocus />
        </label>
        <div className="col" style={{ gap: 6 }}>
          <span className="small muted">{t("configs.quotaPeriod")}</span>
          <Segmented
            value={period}
            onChange={setPeriod}
            options={[
              { value: "month", label: t("configs.quotaMonth") },
              { value: "total", label: t("configs.quotaTotal") },
            ]}
          />
        </div>
        {period === "month" && (
          <label className="row" style={{ gap: 8 }}>
            <span className="small muted">{t("configs.quotaDay")}</span>
            <select className="field" style={{ width: "auto" }} value={day} onChange={(e) => setDay(Number(e.target.value))}>
              {Array.from({ length: 28 }, (_, i) => (
                <option key={i} value={i + 1}>
                  {digits(i + 1)}
                </option>
              ))}
            </select>
          </label>
        )}
        <div className="muted small">{t("configs.quotaHint")}</div>
      </div>
    </Modal>
  );
}

/** Saves one config as a file, or all of them as a zip archive. */
async function exportProfiles(ids: string[]) {
  const file = await act<{ name: string; data: string; count: number }>("profiles.export", { ids });
  if (!file) return;
  if (inWails) {
    if (await act<boolean>("ui.saveFile", { name: file.name, data: file.data })) toast(t("configs.saved"), "success");
    return;
  }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([Uint8Array.from(atob(file.data), (c) => c.charCodeAt(0))]));
  a.download = file.name;
  a.click();
  URL.revokeObjectURL(a.href);
}

function Row({ p, rank }: { p: Profile; rank?: number }) {
  const status = useStore((s) => s.status);
  const q = useStore((s) => s.quality[p.id]);
  const [dlg, setDlg] = useState<"rename" | "edit" | "quota" | "delete" | null>(null);
  const active = status.profileId === p.id && status.state !== "disconnected";
  const quota = p.quota && p.quota.limitBytes > 0 ? p.quota : undefined;
  return (
    <div className={`item ${active && status.state === "connected" ? "active" : ""}`}>
      {rank !== undefined && <span className={`rank ${rank === 1 ? "first" : ""}`}>{rank ? digits(rank) : "·"}</span>}
      <span className="avatar" style={avatarStyle(p.name)}>
        {initials(p.name)}
      </span>
      <div className="grow">
        <div className="row" style={{ gap: 8 }}>
          <span className="title ellipsis">{isolate(p.name)}</span>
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
          { label: t("configs.setQuota"), icon: <Gauge size={15} />, onClick: () => setDlg("quota") },
          ...(p.protocol === "openvpn"
            ? [{ label: t("login.open"), icon: <KeyRound size={15} />, onClick: () => setState({ login: p }) }]
            : []),
          { label: t("configs.share"), icon: <Download size={15} />, onClick: () => exportProfiles([p.id]) },
          { label: t("configs.delete"), icon: <Trash2 size={15} />, onClick: () => setDlg("delete"), danger: true },
        ]}
      />
      {dlg === "rename" && <RenameDialog p={p} onClose={() => setDlg(null)} />}
      {dlg === "edit" && <EditDialog p={p} onClose={() => setDlg(null)} />}
      {dlg === "quota" && <QuotaDialog p={p} onClose={() => setDlg(null)} />}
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
  // A star moves a config up in the list, not in the ranking.
  const ranking = sort === "best" ? list.filter((p) => quality[p.id]?.quality?.ok).sort((a, b) => quality[a.id]!.quality!.score - quality[b.id]!.quality!.score) : [];
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("configs.title")}</h1>
        </div>
        <span className="spacer" />
        {profiles.length > 0 && (
          <button className="btn ghost" title={t("configs.backupHint")} onClick={() => exportProfiles([])}>
            <Download size={16} />
            {t("configs.backup")}
          </button>
        )}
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
          {list.map((p) => (
            <Row key={p.id} p={p} rank={ranking.length ? ranking.indexOf(p) + 1 : undefined} />
          ))}
        </div>
      )}
      {adding && <ImportDialog onClose={() => setAdding(false)} />}
    </div>
  );
}
