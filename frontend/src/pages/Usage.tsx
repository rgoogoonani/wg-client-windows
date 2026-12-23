import { ArrowDown, ArrowUp, BarChart3, RotateCcw, Table2 } from "lucide-react";
import { useEffect, useState } from "react";
import type { AppUsage, UsagePoint, UsageSummary } from "../api/types";
import { Legend, StackedColumns } from "../components/Chart";
import { Confirm, Glass, Segmented, Spinner } from "../components/ui";
import { call } from "../api/transport";
import { isolate, lang, type MessageKey, t } from "../i18n";
import { axisUnit, bytes, bytesParts, tick, timeLabel } from "../lib/format";
import { act, useStore } from "../store";

type Range = "1h" | "24h" | "7d" | "30d" | "12m";
const ranges: Range[] = ["1h", "24h", "7d", "30d", "12m"];

const DOWN = "var(--series-1)";
const UP = "var(--series-2)";

/** Full date and time of a bucket for tooltips and the table. */
function bucketTitle(unix: number, range: Range): string {
  const d = new Date(unix * 1000);
  const locale = lang() === "fa" ? "fa-IR" : "en-GB";
  switch (range) {
    case "1h":
      return d.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
    case "24h":
    case "7d":
      return d.toLocaleString(locale, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    case "30d":
      return d.toLocaleDateString(locale, { weekday: "short", day: "numeric", month: "long" });
    default:
      return d.toLocaleDateString(locale, { year: "numeric", month: "long" });
  }
}

function SummaryTile({ label, rx, tx }: { label: string; rx: number; tx: number }) {
  const [n, u] = bytesParts(rx + tx);
  return (
    <div className="tile">
      <div className="label">{label}</div>
      <div className="value num">
        {n}
        <small>{u}</small>
      </div>
      <div className="row small muted" style={{ gap: 10, marginTop: 4 }}>
        <span className="row" style={{ gap: 3 }}>
          <ArrowDown size={12} color={DOWN} />
          <span className="num">{bytes(rx)}</span>
        </span>
        <span className="row" style={{ gap: 3 }}>
          <ArrowUp size={12} color={UP} />
          <span className="num">{bytes(tx)}</span>
        </span>
      </div>
    </div>
  );
}

function Bars({ rows }: { rows: { key: string; label: string; total: number; detail?: string }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.total));
  return (
    <div>
      {rows.map((r) => (
        <div key={r.key} className="bar-row" title={r.detail ?? r.label}>
          <span className="ellipsis">{r.label}</span>
          <div className="bar-track">
            <div className="bar-fill" style={{ width: `${Math.max(0.5, (r.total / max) * 100)}%` }} />
          </div>
          <span className="num small" style={{ minWidth: 80, textAlign: "end" }}>
            {bytes(r.total)}
          </span>
        </div>
      ))}
    </div>
  );
}

export default function UsagePage() {
  const profiles = useStore((s) => s.profiles);
  const status = useStore((s) => s.status);
  const [id, setId] = useState("");
  const [range, setRange] = useState<Range>("24h");
  const [table, setTable] = useState(false);
  const [points, setPoints] = useState<UsagePoint[] | null>(null);
  const [summary, setSummary] = useState<UsageSummary | null>(null);
  const [apps, setApps] = useState<AppUsage[]>([]);
  const [confirm, setConfirm] = useState(false);
  const [refresh, setRefresh] = useState(0);

  // Refresh every 30 s while connected; history changes once per minute.
  useEffect(() => {
    if (status.state !== "connected") return;
    const h = setInterval(() => setRefresh((n) => n + 1), 30_000);
    return () => clearInterval(h);
  }, [status.state]);

  useEffect(() => {
    let live = true;
    call<UsagePoint[]>("stats.series", { id, range })
      .then((p) => live && setPoints(p ?? []))
      .catch(() => live && setPoints([]));
    return () => {
      live = false;
    };
  }, [id, range, refresh, profiles]);

  useEffect(() => {
    let live = true;
    call<UsageSummary>("stats.summary", { id })
      .then((s) => live && setSummary(s))
      .catch(() => {});
    call<AppUsage[]>("stats.apps", { id, days: 30 })
      .then((a) => live && setApps(a ?? []))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [id, refresh, profiles]);

  const selected = profiles.find((p) => p.id === id);
  const x = (points ?? []).map((p) => p.t);
  const series = [
    { key: "rx", label: t("home.download"), color: DOWN, values: (points ?? []).map((p) => p.rx) },
    { key: "tx", label: t("home.upload"), color: UP, values: (points ?? []).map((p) => p.tx) },
  ];
  const rangeTotal = (points ?? []).reduce((s, p) => s + p.rx + p.tx, 0);
  const { div, unit } = axisUnit(Math.max(1, ...(points ?? []).map((p) => p.rx + p.tx)), "bytes");
  const scaled = series.map((s) => ({ ...s, values: s.values.map((v) => (v ?? 0) / div) }));
  const perConfig = profiles
    .map((p) => ({ key: p.id, label: isolate(p.name), total: p.month }))
    .filter((r) => r.total > 0)
    .sort((a, b) => b.total - a.total);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("usage.title")}</h1>
        </div>
        <span className="spacer" />
        <select className="field" style={{ width: "auto", minWidth: 180 }} value={id} onChange={(e) => setId(e.target.value)} aria-label={t("monitor.forConfig")}>
          <option value="">{t("usage.allConfigs")}</option>
          {profiles.map((p) => (
            <option key={p.id} value={p.id}>
              {isolate(p.name)}
            </option>
          ))}
        </select>
        {selected && (
          <button className="btn ghost sm" onClick={() => setConfirm(true)}>
            <RotateCcw size={14} />
            {t("usage.reset")}
          </button>
        )}
      </div>

      {summary && (
        <div className="stat-tiles five">
          {(["today", "yesterday", "week", "month", "total"] as const).map((k) => (
            <SummaryTile key={k} label={t(`usage.${k}` as MessageKey)} rx={summary[k].rx} tx={summary[k].tx} />
          ))}
        </div>
      )}

      <Glass className="card">
        <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
          <Segmented value={range} onChange={setRange} options={ranges.map((r) => ({ value: r, label: t(`usage.range.${r}` as MessageKey) }))} />
          <span style={{ flex: 1 }} />
          <span className="muted small">
            {t("usage.inRange")}: <b className="num" style={{ color: "var(--ink-1)" }}>{bytes(rangeTotal)}</b>
          </span>
          <button className="btn ghost sm" onClick={() => setTable(!table)} aria-pressed={table}>
            {table ? <BarChart3 size={14} /> : <Table2 size={14} />}
            {table ? t("usage.chart") : t("usage.table")}
          </button>
        </div>
        {points === null ? (
          <div className="empty">
            <Spinner />
          </div>
        ) : table ? (
          <div style={{ maxHeight: 260, overflow: "auto" }}>
            <table className="data">
              <thead>
                <tr>
                  <th>{t("usage.time")}</th>
                  <th>{t("home.download")}</th>
                  <th>{t("home.upload")}</th>
                  <th>{t("usage.sum")}</th>
                </tr>
              </thead>
              <tbody>
                {[...(points ?? [])].reverse().map((p) => (
                  <tr key={p.t}>
                    <td>{bucketTitle(p.t, range)}</td>
                    <td className="num">{bytes(p.rx)}</td>
                    <td className="num">{bytes(p.tx)}</td>
                    <td className="num">{bytes(p.rx + p.tx)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <>
            <div className="muted small" dir="ltr" style={{ marginBottom: 4, textAlign: "left" }}>
              {unit}
            </div>
            <StackedColumns
              x={x}
              series={scaled}
              height={220}
              ariaLabel={t("usage.title")}
              yFormat={tick}
              tipFormat={(v) => bytes(v * div)}
              xFormat={(v) => timeLabel(v, range)}
              tipTitle={(v) => bucketTitle(v, range)}
            />
            <div style={{ marginTop: 10 }}>
              <Legend shape="rect" items={series.map((s) => ({ label: s.label, color: s.color }))} />
            </div>
          </>
        )}
      </Glass>

      <div className="grid-2">
        {!id && (
          <Glass className="card">
            <h3>
              {t("usage.perConfig")} · {t("usage.month")}
            </h3>
            {perConfig.length ? <Bars rows={perConfig} /> : <div className="muted small">{t("usage.none")}</div>}
          </Glass>
        )}
        <Glass className="card" style={id ? { gridColumn: "1 / -1" } : undefined}>
          <h3>
            {t("usage.perApp")} · {t("usage.days", { n: 30 })}
          </h3>
          {apps.length ? (
            <Bars rows={apps.slice(0, 12).map((a) => ({ key: a.app, label: a.app.replace(/\.exe$/i, ""), total: a.rx + a.tx, detail: `${t("home.download")}: ${bytes(a.rx)} · ${t("home.upload")}: ${bytes(a.tx)}` }))} />
          ) : (
            <div className="muted small">{t("usage.noApps")}</div>
          )}
        </Glass>
      </div>

      {confirm && selected && (
        <Confirm
          danger
          text={t("usage.resetConfirm", { name: selected.name })}
          onClose={() => setConfirm(false)}
          onYes={async () => {
            await act("stats.reset", { id: selected.id });
            setRefresh((n) => n + 1);
          }}
        />
      )}
    </div>
  );
}
