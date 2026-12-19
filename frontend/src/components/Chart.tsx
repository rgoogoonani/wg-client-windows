// Small SVG charts following the dataviz rules: thin marks, hairline grid,
// one y axis, crosshair tooltip on lines, per-column tooltip on bars, and a
// legend for two series. Time runs left to right in both languages.

import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";

export interface Series {
  key: string;
  label: string;
  color: string; // CSS color (var(--series-1) ...)
  values: (number | null)[]; // null = gap (lost sample, no data)
}

export interface RefLine {
  value: number;
  label: string;
}

interface Common {
  x: number[];
  series: Series[];
  height?: number;
  yFormat: (v: number) => string;
  /** Tooltip values (default: yFormat), e.g. with units the axis leaves out. */
  tipFormat?: (v: number) => string;
  xFormat: (x: number) => string;
  tipTitle?: (x: number) => string;
  refLines?: RefLine[];
  minY?: number; // the y axis starts at 0 and reaches at least minY
  ariaLabel: string;
}

function useWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [w, setW] = useState(0);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    setW(el.clientWidth);
    const ro = new ResizeObserver(() => setW(el.clientWidth));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w];
}

/** Rounded "nice" ticks from 0 to at least max. */
export function niceTicks(max: number, count = 4): number[] {
  if (!(max > 0)) return [0, 1];
  const raw = max / count;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? raw;
  const ticks: number[] = [];
  for (let v = 0; v <= max + step * 0.999; v += step) ticks.push(v);
  if (ticks[ticks.length - 1] < max) ticks.push(ticks[ticks.length - 1] + step);
  return ticks;
}

const PAD = { top: 10, right: 12, bottom: 24, left: 48 };

function Frame({
  width,
  height,
  ticks,
  y,
  yFormat,
  xLabels,
  children,
}: {
  width: number;
  height: number;
  ticks: number[];
  y: (v: number) => number;
  yFormat: (v: number) => string;
  xLabels: { x: number; text: string }[];
  children: ReactNode;
}) {
  return (
    <>
      {ticks.map((tk) => (
        <g key={tk}>
          <line x1={PAD.left} x2={width - PAD.right} y1={y(tk)} y2={y(tk)} stroke={tk === 0 ? "var(--axis)" : "var(--grid)"} strokeWidth={1} shapeRendering="crispEdges" />
          <text x={PAD.left - 8} y={y(tk)} dy="0.35em" textAnchor="end" fontSize={11} fill="var(--ink-3)" className="num">
            {yFormat(tk)}
          </text>
        </g>
      ))}
      {xLabels.map((l, i) => (
        <text key={i} x={l.x} y={height - 6} textAnchor="middle" fontSize={11} fill="var(--ink-3)">
          {l.text}
        </text>
      ))}
      {children}
    </>
  );
}

function pickLabels(n: number, width: number): number[] {
  const want = Math.max(2, Math.min(6, Math.floor(width / 110)));
  if (n <= want) return Array.from({ length: n }, (_, i) => i);
  const out: number[] = [];
  for (let i = 0; i < want; i++) out.push(Math.round((i * (n - 1)) / (want - 1)));
  return out;
}

function Tooltip({ x, y, width, children }: { x: number; y: number; width: number; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(140);
  useEffect(() => {
    if (ref.current) setW(ref.current.offsetWidth);
  });
  const left = Math.min(Math.max(x + 12, 0), width - w - 2);
  const flip = x + 12 + w > width;
  return (
    <div ref={ref} className="tip" style={{ left: flip ? Math.max(0, x - w - 12) : left, top: Math.max(0, y) }}>
      {children}
    </div>
  );
}

/** Line (optionally with a 10% area wash) over time. */
export function LineChart({ x, series, height = 180, yFormat, tipFormat, xFormat, tipTitle, refLines, minY = 0, ariaLabel, area }: Common & { area?: boolean }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const max = useMemo(() => {
    let m = minY;
    for (const s of series) for (const v of s.values) if (v !== null && v > m) m = v;
    for (const r of refLines ?? []) if (r.value > m * 0.9 && r.value <= m * 1.5) m = Math.max(m, r.value);
    return m;
  }, [series, minY, refLines]);
  const ticks = niceTicks(max);
  const top = ticks[ticks.length - 1] || 1;
  const n = x.length;
  const plotW = Math.max(10, width - PAD.left - PAD.right);
  const xs = (i: number) => PAD.left + (n <= 1 ? plotW / 2 : (i * plotW) / (n - 1));
  const ys = (v: number) => PAD.top + (1 - v / top) * (height - PAD.top - PAD.bottom);
  const labels = pickLabels(n, width).map((i) => ({ x: xs(i), text: xFormat(x[i]) }));

  const paths = series.map((s) => {
    let d = "";
    let a = "";
    let run: [number, number][] = [];
    const flush = () => {
      if (run.length) {
        d += run.map(([px, py], j) => `${j ? "L" : "M"}${px.toFixed(1)},${py.toFixed(1)}`).join("");
        if (area && run.length > 1) {
          a += `M${run[0][0].toFixed(1)},${ys(0)}` + run.map(([px, py]) => `L${px.toFixed(1)},${py.toFixed(1)}`).join("") + `L${run[run.length - 1][0].toFixed(1)},${ys(0)}Z`;
        }
      }
      run = [];
    };
    s.values.forEach((v, i) => {
      if (v === null) flush();
      else run.push([xs(i), ys(v)]);
    });
    flush();
    return { s, d, a };
  });

  const onMove = (e: React.PointerEvent<SVGRectElement>) => {
    const r = (e.currentTarget as SVGRectElement).getBoundingClientRect();
    const px = e.clientX - r.left;
    const i = n <= 1 ? 0 : Math.round((px / r.width) * (n - 1));
    setHover(Math.max(0, Math.min(n - 1, i)));
  };

  return (
    <div className="chart" ref={ref} dir="ltr">
      {width > 0 && (
        <svg height={height} role="img" aria-label={ariaLabel}>
          <Frame width={width} height={height} ticks={ticks} y={ys} yFormat={yFormat} xLabels={labels}>
            {(refLines ?? [])
              .filter((r) => r.value <= top)
              .map((r) => (
                <g key={r.label}>
                  <line x1={PAD.left} x2={width - PAD.right} y1={ys(r.value)} y2={ys(r.value)} stroke="var(--ink-3)" strokeWidth={1.5} strokeDasharray="6 4" />
                  <text x={width - PAD.right} y={ys(r.value) - 5} textAnchor="end" fontSize={10.5} fill="var(--ink-3)">
                    {r.label}
                  </text>
                </g>
              ))}
            {paths.map(({ s, a }) => a && <path key={s.key + "a"} d={a} fill={s.color} opacity={0.1} />)}
            {paths.map(({ s, d }) => (
              <path key={s.key} d={d} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
            ))}
            {hover !== null && (
              <g>
                <line x1={xs(hover)} x2={xs(hover)} y1={PAD.top} y2={height - PAD.bottom} stroke="var(--axis)" strokeWidth={1} />
                {series.map((s) =>
                  s.values[hover] !== null && s.values[hover] !== undefined ? (
                    <circle key={s.key} cx={xs(hover)} cy={ys(s.values[hover] as number)} r={4.5} fill={s.color} stroke="var(--chart-surface)" strokeWidth={2} />
                  ) : null,
                )}
              </g>
            )}
            <rect
              x={PAD.left}
              y={PAD.top}
              width={plotW}
              height={height - PAD.top - PAD.bottom}
              fill="transparent"
              onPointerMove={onMove}
              onPointerLeave={() => setHover(null)}
            />
          </Frame>
        </svg>
      )}
      {hover !== null && width > 0 && (
        <Tooltip x={xs(hover)} y={PAD.top} width={width}>
          <div className="muted small">{(tipTitle ?? xFormat)(x[hover])}</div>
          {series.map((s) => (
            <div key={s.key} className="row">
              <span className="key-line" style={{ background: s.color }} />
              <span className="tv num">{s.values[hover] === null ? "–" : (tipFormat ?? yFormat)(s.values[hover] as number)}</span>
              <span className="muted">{s.label}</span>
            </div>
          ))}
        </Tooltip>
      )}
    </div>
  );
}

/** Stacked columns (download at the base, upload on top). */
export function StackedColumns({ x, series, height = 200, yFormat, tipFormat, xFormat, tipTitle, ariaLabel }: Common) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const n = x.length;
  const totals = x.map((_, i) => series.reduce((sum, s) => sum + (s.values[i] ?? 0), 0));
  const ticks = niceTicks(Math.max(...totals, 1));
  const top = ticks[ticks.length - 1] || 1;
  const plotW = Math.max(10, width - PAD.left - PAD.right);
  const band = plotW / Math.max(1, n);
  const barW = Math.max(2, Math.min(24, band * 0.62));
  const cx = (i: number) => PAD.left + band * (i + 0.5);
  const ys = (v: number) => PAD.top + (1 - v / top) * (height - PAD.top - PAD.bottom);
  const labels = pickLabels(n, width).map((i) => ({ x: cx(i), text: xFormat(x[i]) }));
  const GAP = 2;

  return (
    <div className="chart" ref={ref} dir="ltr">
      {width > 0 && (
        <svg height={height} role="img" aria-label={ariaLabel} onPointerLeave={() => setHover(null)}>
          <Frame width={width} height={height} ticks={ticks} y={ys} yFormat={yFormat} xLabels={labels}>
            {x.map((_, i) => {
              let acc = 0;
              const segs = series
                .map((s) => ({ s, v: s.values[i] ?? 0 }))
                .filter((p) => p.v > 0);
              const lastIdx = segs.length - 1;
              return (
                <g key={i} opacity={hover === null || hover === i ? 1 : 0.55}>
                  {segs.map(({ s, v }, j) => {
                    const y0 = ys(acc);
                    acc += v;
                    const y1 = ys(acc);
                    const h = Math.max(1, y0 - y1 - (j > 0 ? GAP : 0));
                    const yTop = y1;
                    const x0 = cx(i) - barW / 2;
                    if (j === lastIdx && h > 4) {
                      // Rounded data end (top), square at the base.
                      const r = 4;
                      const d = `M${x0},${yTop + h}V${yTop + r}Q${x0},${yTop} ${x0 + r},${yTop}H${x0 + barW - r}Q${x0 + barW},${yTop} ${x0 + barW},${yTop + r}V${yTop + h}Z`;
                      return <path key={s.key} d={d} fill={s.color} />;
                    }
                    return <rect key={s.key} x={x0} y={yTop} width={barW} height={h} fill={s.color} />;
                  })}
                  <rect
                    x={cx(i) - band / 2}
                    y={PAD.top}
                    width={band}
                    height={height - PAD.top - PAD.bottom}
                    fill="transparent"
                    tabIndex={0}
                    onPointerEnter={() => setHover(i)}
                    onFocus={() => setHover(i)}
                    onBlur={() => setHover(null)}
                  />
                </g>
              );
            })}
          </Frame>
        </svg>
      )}
      {hover !== null && width > 0 && (
        <Tooltip x={cx(hover)} y={Math.max(PAD.top, ys(totals[hover]) - 70)} width={width}>
          <div className="muted small">{(tipTitle ?? xFormat)(x[hover])}</div>
          {series.map((s) => (
            <div key={s.key} className="row">
              <span className="key-line" style={{ background: s.color }} />
              <span className="tv num">{(tipFormat ?? yFormat)(s.values[hover] ?? 0)}</span>
              <span className="muted">{s.label}</span>
            </div>
          ))}
        </Tooltip>
      )}
    </div>
  );
}

export function Legend({ items, shape = "line" }: { items: { label: string; color: string }[]; shape?: "line" | "rect" }) {
  return (
    <div className="legend">
      {items.map((it) => (
        <span key={it.label} className="row" style={{ gap: 7 }}>
          <span className={shape === "line" ? "key-line" : "key-rect"} style={{ background: it.color }} />
          {it.label}
        </span>
      ))}
    </div>
  );
}

/** Minimal sparkline for tiles (no axes; the tile shows the number). */
export function Sparkline({ values, color, height = 34 }: { values: number[]; color: string; height?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const max = Math.max(...values, 1);
  const n = values.length;
  const pts = values.map((v, i) => [n <= 1 ? 0 : (i * width) / (n - 1), height - 2 - (v / max) * (height - 4)] as const);
  const d = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join("");
  return (
    <div ref={ref} style={{ height }} dir="ltr" aria-hidden>
      {width > 0 && n > 1 && (
        <svg width={width} height={height}>
          <path d={`${d}L${width},${height}L0,${height}Z`} fill={color} opacity={0.1} />
          <path d={d} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
        </svg>
      )}
    </div>
  );
}
