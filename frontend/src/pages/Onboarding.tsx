import { Gamepad2, Plus, Power, Sun } from "lucide-react";
import { useState } from "react";
import { ImportDialog } from "../components/Dialogs";
import { Logo } from "../components/Shell";
import { Glass, Segmented } from "../components/ui";
import { digits, t } from "../i18n";
import { act, getState, saveSettings, useStore } from "../store";

/** First-run welcome: add configs, pick a mode, press the button. */
export default function Onboarding() {
  const settings = useStore((s) => s.settings);
  const profiles = useStore((s) => s.profiles);
  const [adding, setAdding] = useState(false);
  if (!settings) return null;
  const mode = settings.mode === "gaming" ? "gaming" : "everyday";
  const pick = (m: "everyday" | "gaming") => {
    let gaming = settings.gaming;
    if (m === "gaming" && !gaming.gameId) {
      const first = getState().games?.games[0];
      if (first) gaming = { ...gaming, gameId: first.id };
    }
    act("mode.apply", { mode: m, gaming });
  };
  return (
    <div className="page">
      <Glass className="onboard">
        <Logo size={64} />
        <h1>{t("onboard.welcome")}</h1>
        <div className="muted">{t("onboard.intro")}</div>
        <div className="steps">
          <div className="step">
            <span className="rank first">{digits(1)}</span>
            <b>{t("onboard.step1")}</b>
            <div className="muted small">{t("onboard.step1Hint")}</div>
            <button className="btn sm" style={{ marginTop: 10 }} onClick={() => setAdding(true)}>
              <Plus size={14} />
              {profiles.length ? t("import.result", { n: profiles.length }) : t("configs.add")}
            </button>
          </div>
          <div className="step">
            <span className="rank first">{digits(2)}</span>
            <b>{t("onboard.step2")}</b>
            <Segmented
              block
              value={mode}
              onChange={pick}
              options={[
                { value: "everyday", label: t("mode.everyday"), icon: <Sun size={15} /> },
                { value: "gaming", label: t("mode.gaming"), icon: <Gamepad2 size={15} /> },
              ]}
            />
            <div className="muted small" style={{ marginTop: 8 }}>
              {t(mode === "gaming" ? "mode.gamingHint" : "mode.everydayHint")}
            </div>
          </div>
          <div className="step">
            <span className="rank first">{digits(3)}</span>
            <b>{t("onboard.step3")}</b>
            <Power size={34} color="var(--violet)" style={{ marginTop: 6 }} />
          </div>
        </div>
        <div className="row">
          <button className="btn ghost" onClick={() => saveSettings({ onboardingDone: true })}>
            {t("onboard.skip")}
          </button>
          <button className="btn primary" onClick={() => saveSettings({ onboardingDone: true })}>
            {t("onboard.start")}
          </button>
        </div>
      </Glass>
      {adding && <ImportDialog onClose={() => setAdding(false)} />}
    </div>
  );
}
