import { Component, Suspense, lazy, useLayoutEffect, useRef, type ReactNode } from "react";
import { t } from "./i18n";
import { LoginDialog } from "./components/Dialogs";
import { DropZone, ServiceBanner, Sidebar, TitleBar, Toasts } from "./components/Shell";
import HomePage from "./pages/Home";
import Onboarding from "./pages/Onboarding";
import { useStore, type Page } from "./store";
import { Spinner } from "./components/ui";

// Pages other than Home load on first visit to keep start-up fast.
const pages: Record<Exclude<Page, "home">, React.LazyExoticComponent<() => React.JSX.Element | null>> = {
  configs: lazy(() => import("./pages/Configs")),
  games: lazy(() => import("./pages/Games")),
  monitor: lazy(() => import("./pages/Monitor")),
  usage: lazy(() => import("./pages/Usage")),
  apps: lazy(() => import("./pages/Apps")),
  settings: lazy(() => import("./pages/Settings")),
};

/** Keeps the window usable when one page fails to render. */
class PageBoundary extends Component<{ page: string; children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  componentDidUpdate(prev: { page: string }) {
    if (prev.page !== this.props.page && this.state.error) this.setState({ error: null });
  }
  componentDidCatch(error: Error) {
    console.error("page crashed:", error);
  }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="glass card empty">
        <div style={{ fontWeight: 600, color: "var(--ink-2)" }}>{t("err.unknown")}</div>
        <button className="btn sm" onClick={() => this.setState({ error: null })}>
          {t("common.retry")}
        </button>
      </div>
    );
  }
}

function Current() {
  const page = useStore((s) => s.page);
  const onboarding = useStore((s) => s.settings && !s.settings.onboardingDone);
  if (onboarding && page === "home") return <Onboarding />;
  if (page === "home") return <HomePage />;
  const P = pages[page];
  return (
    <Suspense
      fallback={
        <div className="empty">
          <Spinner />
        </div>
      }
    >
      <P key={page} />
    </Suspense>
  );
}

export default function App() {
  // Re-render everything when the language changes (direction, digits).
  const lang = useStore((s) => s.settings?.language ?? "fa");
  const page = useStore((s) => s.page);
  const onboarding = useStore((s) => !!s.settings && !s.settings.onboardingDone);
  const main = useRef<HTMLElement>(null);
  // Every page starts at its top, however far the last one was scrolled.
  useLayoutEffect(() => {
    if (main.current) main.current.scrollTop = 0;
  }, [page, onboarding]);
  return (
    <>
      <div className="aurora" aria-hidden>
        <i />
        <i />
        <i />
      </div>
      <div className="app" key={lang}>
      <TitleBar />
      <div className="body">
        <Sidebar />
        <main className="main" ref={main}>
          <div className="col" style={{ gap: 14 }}>
            <ServiceBanner />
            <PageBoundary page={page}>
              <Current />
            </PageBoundary>
          </div>
        </main>
      </div>
      <Toasts />
      <DropZone />
      <LoginDialog />
      </div>
    </>
  );
}
