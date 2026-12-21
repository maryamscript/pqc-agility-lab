import { useEffect, useState } from "react";
import { simulate } from "../api";
import { mosca, plural, verdict, yearsNeeded } from "../lib";
import type { Assessment } from "../types";
import { ExposureTimeline } from "./ExposureTimeline";
import { Slider } from "./Slider";

export interface ExposureState {
  shelfLife: number;
  setShelfLife: (value: number) => void;
  yearsToCrqc: number;
  setYearsToCrqc: (value: number) => void;
  perYear: number;
  setPerYear: (value: number) => void;
  /** Keys to replace, or null when nothing has been counted yet. */
  keys: number | null;
  migrationYears: number;
  assessment: Assessment;
  backendCheck: Assessment | null;
  agrees: boolean;
}

/** The numbers behind the exposure timeline, shared by the demo and the planner. */
export function useExposure(keys: number | null): ExposureState {
  const [shelfLife, setShelfLife] = useState(12);
  const [yearsToCrqc, setYearsToCrqc] = useState(15);
  const [perYear, setPerYear] = useState(2);
  // The backend's answer is kept with the inputs it was computed for, so an old
  // answer is never compared with new slider values.
  const [backend, setBackend] = useState<{ inputs: string; assessment: Assessment } | null>(null);
  const inputs = `${keys}|${perYear}|${shelfLife}|${yearsToCrqc}`;

  const migrationYears = yearsNeeded(keys ?? 0, perYear);
  const assessment = mosca(shelfLife, migrationYears, yearsToCrqc);

  // The backend double-checks the maths (POST /simulation).
  useEffect(() => {
    if (keys === null) {
      setBackend(null);
      return;
    }
    let live = true;
    const timer = window.setTimeout(() => {
      simulate({ vulnerableComponents: keys, componentsPerYear: perYear, shelfLifeYears: shelfLife, yearsToCrqc })
        .then((r) => live && setBackend({ inputs, assessment: r.assessment }))
        .catch(() => live && setBackend(null));
    }, 300);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [keys, perYear, shelfLife, yearsToCrqc, inputs]);

  const backendCheck = backend && backend.inputs === inputs ? backend.assessment : null;
  const agrees =
    backendCheck !== null &&
    backendCheck.at_risk === assessment.at_risk &&
    Math.abs(backendCheck.exposure_years - assessment.exposure_years) < 0.011 &&
    backendCheck.migration_years === assessment.migration_years;

  return {
    shelfLife, setShelfLife, yearsToCrqc, setYearsToCrqc, perYear, setPerYear,
    keys, migrationYears, assessment, backendCheck, agrees,
  };
}

/** Timeline, plain-language verdict and the three sliders that drive them. */
export function ExposurePanel(props: { state: ExposureState; idleMessage?: string; idleHint?: string }) {
  const s = props.state;
  const scanned = s.keys !== null;

  return (
    <div className="exposure">
      <ExposureTimeline a={s.assessment} scanned={scanned} />
      <p className={`verdict${scanned ? (s.assessment.at_risk ? " bad" : " good") : ""}`} aria-live="polite">
        {verdict(s.assessment, scanned, props.idleMessage)}
      </p>
      <div className="controls">
        <Slider label="Data must stay secret for" value={s.shelfLife} min={1} max={30}
          format={(v) => plural(v, "year")} onChange={s.setShelfLife} />
        <Slider label="Quantum computers arrive in" value={s.yearsToCrqc} min={1} max={40}
          format={(v) => plural(v, "year")} hint="Your assumption, not a forecast" onChange={s.setYearsToCrqc} />
        <Slider label="Keys your team can replace per year" value={s.perYear} min={1} max={10}
          disabled={!scanned} format={(v) => String(v)}
          hint={scanned ? undefined : props.idleHint ?? "Available after the scan."} onChange={s.setPerYear} />
      </div>
      {scanned && s.backendCheck && (
        <p className={`check${s.agrees ? "" : " warn"}`}>
          {s.agrees
            ? "The backend confirms this result."
            : `The backend disagrees: ${s.backendCheck.at_risk ? "at risk" : "safe"}, ${plural(s.backendCheck.migration_years, "year")} to migrate.`}
        </p>
      )}
    </div>
  );
}
