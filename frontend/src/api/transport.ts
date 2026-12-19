// The app runs inside the Wails webview (production) or in a normal browser
// against `wgclient --dev-ui` (development and screenshot tests). Both speak
// the same envelope: {"result": ...} or {"error": {"code", "message"}}.

import type { ServiceEvent } from "./types";

export class ApiError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

interface Envelope {
  result?: unknown;
  error?: { code: string; message: string };
}

export const inWails =
  typeof window !== "undefined" &&
  (window.location.hostname === "wails.localhost" || window.location.protocol === "wails:");

const BRIDGE = "github.com/rgoogoonani/wg-client-windows/internal/ui.Frontend.Call";

type Runtime = typeof import("@wailsio/runtime");
let runtime: Promise<Runtime> | null = null;
export function wails(): Promise<Runtime> {
  if (!runtime) runtime = import("@wailsio/runtime");
  return runtime;
}

function unwrap<T>(text: string): T {
  const env = JSON.parse(text) as Envelope;
  if (env.error) throw new ApiError(env.error.code, env.error.message);
  return env.result as T;
}

export async function call<T = unknown>(method: string, params?: unknown): Promise<T> {
  const body = params === undefined ? "" : JSON.stringify(params);
  if (inWails) {
    const rt = await wails();
    const text = (await rt.Call.ByName(BRIDGE, method, body)) as string;
    return unwrap<T>(text);
  }
  const res = await fetch("/rpc", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-WGC": "1" },
    body: JSON.stringify({ method, params: params ?? null }),
  });
  if (!res.ok) throw new ApiError("service_unavailable", `HTTP ${res.status}`);
  return unwrap<T>(await res.text());
}

/** Subscribes to service events; returns an unsubscribe function. */
export function subscribe(fn: (ev: ServiceEvent) => void): () => void {
  if (inWails) {
    let off: (() => void) | null = null;
    let cancelled = false;
    wails().then((rt) => {
      if (cancelled) return;
      off = rt.Events.On("svc", (e: { data: unknown }) => {
        const raw = e.data;
        try {
          fn(typeof raw === "string" ? JSON.parse(raw) : (raw as ServiceEvent));
        } catch {
          /* ignore malformed events */
        }
      });
      // Ask the Go side to (re)send the current service state.
      rt.Call.ByName(BRIDGE, "ui.hello", "").catch(() => {});
    });
    return () => {
      cancelled = true;
      off?.();
    };
  }
  const es = new EventSource("/events");
  es.onmessage = (m) => {
    try {
      fn(JSON.parse(m.data));
    } catch {
      /* ignore */
    }
  };
  return () => es.close();
}
