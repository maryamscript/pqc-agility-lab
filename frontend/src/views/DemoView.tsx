import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { scanProject, simulate } from "../api";
import { DEMO_FILES, DEMO_NAME } from "../demoProject";
import {
  aggregate, buildSchedule, componentKey, download, keyLabel, levelText, migratedKeys, mosca,
  plural, rankComponents, verdict, yearsNeeded,
} from "../lib";
import type { Assessment, Component, Engine, ProjectScan } from "../types";
import { CodeView, type Mark } from "../components/CodeView";
import { CopyButton } from "../components/CopyButton";
import { ExposureTimeline } from "../components/ExposureTimeline";
import { RiskChip } from "../components/RiskChip";
import { Segmented } from "../components/Segmented";
import { Slider } from "../components/Slider";

const MAX_SCORE = 40;
const SHIM_COMMANDS = `cd shim
cmake -S . -B build
cmake --build build
./build/pqc_shim_demo ../examples/config.yaml`;

export default function DemoView() {
  const [engine, setEngine] = useState<Engine>("extended");
  const [dataValue, setDataValue] = useState(10);
  const [scan, setScan] = useState<ProjectScan | null>(null);
  const [busy, setBusy] = useState(false);
  const [rescoring, setRescoring] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [shelfLife, setShelfLife] = useState(12);
  const [yearsToCrqc, setYearsToCrqc] = useState(15);
  const [perYear, setPerYear] = useState(2);
  const [year, setYear] = useState(0);

  const [selected, setSelected] = useState(DEMO_FILES[0].path);
  const [focusLine, setFocusLine] = useState<number | null>(null);
  const [backendCheck, setBackendCheck] = useState<Assessment | null>(null);

  const token = useRef(0);
  const findRef = useRef<HTMLElement | null>(null);

  // ---------------------------------------------------------------- scanning
  const runScan = useCallback(async (which: Engine, value: number, quiet: boolean) => {
    const mine = ++token.current;
    quiet ? setRescoring(true) : setBusy(true);
    setError(null);
    try {
      const scans = await scanProject(DEMO_FILES, which, value);
      if (mine === token.current) setScan(aggregate(scans));
    } catch (e) {
      if (mine === token.current) setError((e as Error).message);
    } finally {
      if (mine === token.current) {
        setBusy(false);
        setRescoring(false);
      }
    }
  }, []);

  // Changing the scanner or the data sensitivity re-scans (after a short pause for the slider).
  const firstRun = useRef(true);
  useEffect(() => {
    if (firstRun.current) {
      firstRun.current = false;
      return;
    }
    if (!scan) return;
    const timer = window.setTimeout(() => runScan(engine, dataValue, true), 320);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [engine, dataValue]);

  // ------------------------------------------------------------- derived data
  const components = scan?.components ?? [];
  const migrationYears = yearsNeeded(components.length, perYear);
  const assessment = mosca(shelfLife, migrationYears, yearsToCrqc);
  const ranked = useMemo(() => rankComponents(components), [components]);
  const schedule = useMemo(() => buildSchedule(components, perYear), [components, perYear]);
  const migrated = useMemo(() => migratedKeys(components, perYear, year), [components, perYear, year]);

  useEffect(() => {
    if (year > migrationYears) setYear(migrationYears);
  }, [migrationYears, year]);

  // The backend double-checks the timeline maths (POST /simulation).
  useEffect(() => {
    if (!scan) return;
    let live = true;
    const timer = window.setTimeout(() => {
      simulate({
        vulnerableComponents: components.length,
        componentsPerYear: perYear,
        shelfLifeYears: shelfLife,
        yearsToCrqc,
      })
        .then((r) => live && setBackendCheck(r.assessment))
        .catch(() => live && setBackendCheck(null));
    }, 300);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [scan, components.length, perYear, shelfLife, yearsToCrqc]);

  const agrees =
    backendCheck !== null &&
    backendCheck.at_risk === assessment.at_risk &&
    Math.abs(backendCheck.exposure_years - assessment.exposure_years) < 0.011 &&
    backendCheck.migration_years === assessment.migration_years;

  // ----------------------------------------------------------------- the code
  const file = DEMO_FILES.find((f) => f.path === selected) ?? DEMO_FILES[0];
  const fileComponents = components.filter((c) => c.file === file.path);
  const marks: Record<number, Mark> = {};
  for (const c of fileComponents) {
    const done = migrated.has(componentKey(c));
    marks[c.line] = done
      ? { tone: "done", label: "Migrated to ML-KEM hybrid" }
      : { tone: c.risk.level.toLowerCase() as Mark["tone"], label: `${keyLabel(c)}, ${levelText(c.risk.level).toLowerCase()} risk` };
  }

  function jumpTo(c: Component) {
    setSelected(c.file);
    setFocusLine(c.line);
    findRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  const counts = (path: string) => components.filter((c) => c.file === path).length;

  return (
    <div className="demo">
      {/* ------------------------------------------------------------------ hero */}
      <section className="hero">
        <div className="hero-copy">
          <h1>Will your encryption survive quantum computers?</h1>
          <p className="lead">
            Quantum computers will break RSA and elliptic-curve keys. Attackers can record encrypted data today and
            read it years from now. This tool finds those keys in code, ranks them by risk, and plans the move to
            post-quantum cryptography.
          </p>
          <div className="cta-row">
            <button className="primary big" onClick={() => runScan(engine, dataValue, false)} disabled={busy}>
              {busy ? `Scanning ${DEMO_FILES.length} files` : scan ? "Run again" : "Run the demo"}
            </button>
            {!scan && !busy && <span className="muted">Scans the sample project below: {DEMO_NAME}.</span>}
            {scan && !busy && (
              <button className="link" onClick={() => findRef.current?.scrollIntoView({ behavior: "smooth" })}>
                See where the keys are
              </button>
            )}
          </div>
          {error && <p className="error" role="alert">{error}</p>}
        </div>

        <div className="hero-visual">
          <ExposureTimeline a={assessment} scanned={!!scan} />
          <p className={`verdict${scan ? (assessment.at_risk ? " bad" : " good") : ""}`} aria-live="polite">
            {verdict(assessment, !!scan)}
          </p>
          <div className="controls">
            <Slider label="Data must stay secret for" value={shelfLife} min={1} max={30} format={(v) => plural(v, "year")}
              onChange={setShelfLife} />
            <Slider label="Quantum computers arrive in" value={yearsToCrqc} min={1} max={40} format={(v) => plural(v, "year")}
              hint="Your assumption, not a forecast." onChange={setYearsToCrqc} />
            <Slider label="Keys your team can replace per year" value={perYear} min={1} max={10}
              disabled={!scan} format={(v) => String(v)} hint={scan ? undefined : "Available after the scan."}
              onChange={setPerYear} />
          </div>
          {scan && backendCheck && (
            <p className={`check${agrees ? "" : " warn"}`}>
              {agrees
                ? "The backend (POST /simulation) reaches the same result."
                : `The backend reports a different result: ${backendCheck.at_risk ? "at risk" : "safe"}, ${plural(backendCheck.migration_years, "year")} to migrate.`}
            </p>
          )}
        </div>
      </section>

      {/* ------------------------------------------------------------------ steps */}
      <ol className="steps">
        <li className="step" ref={findRef as React.RefObject<HTMLLIElement>}>
          <div className="step-head">
            <span className="step-no" aria-hidden="true">1</span>
            <div>
              <h2>Find the keys</h2>
              <p className="sub">
                {scan
                  ? `${components.length} quantum-vulnerable key${components.length === 1 ? "" : "s"} in ${scan.filesWithFindings} of ${DEMO_FILES.length} files, found in ${Math.round(scan.totalMs)} ms.`
                  : `${DEMO_FILES.length} files, not scanned yet.`}
              </p>
            </div>
            <Segmented
              label="Scanner"
              value={engine}
              onChange={setEngine}
              options={[
                { value: "extended", label: "Extended scanner", hint: "POST /cbom: recognises more OpenSSL calls" },
                { value: "basic", label: "Basic scanner", hint: "POST /scan: the original two C++ patterns" },
              ]}
            />
          </div>

          <div className="workbench">
            <ul className="files" aria-label="Project files">
              {DEMO_FILES.map((f) => (
                <li key={f.path}>
                  <button className={f.path === selected ? "on" : ""} onClick={() => { setSelected(f.path); setFocusLine(null); }}>
                    <span className="path">{f.path}</span>
                    <span className="count">
                      {!scan ? "" : counts(f.path) === 0 ? "no keys" : `${counts(f.path)} key${counts(f.path) === 1 ? "" : "s"}`}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            <div className="viewer">
              <CodeView text={file.text} marks={marks} focusLine={focusLine} label={`Source of ${file.path}`} />
              {file.note && scan && <p className="note">{file.note}</p>}
            </div>
          </div>
        </li>

        {scan && (
          <>
            <li className="step">
              <div className="step-head">
                <span className="step-no" aria-hidden="true">2</span>
                <div>
                  <h2>Rank them by risk</h2>
                  <p className="sub">The highest score is the most urgent. Select a key to see its code.</p>
                </div>
              </div>
              <div className="rank-layout">
                <ul className={`ranking${rescoring ? " busy" : ""}`}>
                  {ranked.map((c) => (
                    <li key={componentKey(c)}>
                      <button onClick={() => jumpTo(c)} className={migrated.has(componentKey(c)) ? "done" : ""}>
                        <span className="what">{keyLabel(c)}</span>
                        <span className="where">{c.file}, line {c.line}</span>
                        <span className="score">{c.risk.score}</span>
                        {migrated.has(componentKey(c)) ? <span className="chip lvl-done">Migrated</span> : <RiskChip level={c.risk.level} />}
                        <span className="bar" aria-hidden="true">
                          <span className={`fill lvl-${c.risk.level.toLowerCase()}`} style={{ width: `${Math.min(100, (c.risk.score / MAX_SCORE) * 100)}%` }} />
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
                <div className="rank-side">
                  <Slider label="How sensitive is the protected data?" value={dataValue} min={0} max={50}
                    hint="Raising it raises every score. Try 0, then 50." onChange={setDataValue}
                    disabled={engine === "basic"} />
                  {engine === "basic" && <p className="note">Scores are fixed with the basic scanner. Switch to the extended scanner to change them.</p>}
                  <p className="formula">
                    Risk = (10 × algorithm weight) + (data sensitivity × 1.5). RSA and ECC are all quantum-vulnerable, so
                    smaller RSA keys score higher: they are also the weakest against ordinary attacks.
                  </p>
                </div>
              </div>
            </li>

            <li className="step">
              <div className="step-head">
                <span className="step-no" aria-hidden="true">3</span>
                <div>
                  <h2>Plan the migration</h2>
                  <p className="sub">
                    {components.length === 0
                      ? "Nothing to migrate."
                      : `Replacing ${components.length} keys at ${perYear} a year takes ${plural(migrationYears, "year")}. The riskiest keys go first.`}
                  </p>
                </div>
              </div>
              {components.length > 0 && (
                <div className="plan-layout">
                  <div className="scrub">
                    <Slider label="Preview the migration" value={year} min={0} max={migrationYears}
                      format={(v) => (v === 0 ? "Today" : `After year ${v}`)}
                      hint="Moves the plan forward: fixed keys turn green in the ranking and in the code." onChange={setYear} />
                  </div>
                  <ol className="schedule">
                    {schedule.map((s) => (
                      <li key={s.year} className={s.year === year ? "now" : s.year < year ? "past" : ""}>
                        <span className="yr">Year {s.year}</span>
                        <span className="items">{s.migrated.map((c) => `${keyLabel(c)} (${c.file.split("/").pop()}:${c.line})`).join(", ")}</span>
                        <span className="left">{s.remaining === 0 ? "All done" : `${s.remaining} left`}</span>
                      </li>
                    ))}
                  </ol>
                </div>
              )}
            </li>

            <li className="step">
              <div className="step-head">
                <span className="step-no" aria-hidden="true">4</span>
                <div>
                  <h2>Protect with a policy</h2>
                  <p className="sub">
                    {scan.mode === "PQC_HYBRID"
                      ? "Quantum-vulnerable keys were found, so the policy asks for hybrid mode: a classical key and ML-KEM-768 together."
                      : "No quantum-vulnerable keys were found, so the policy stays classical."}
                  </p>
                </div>
                <div className="actions">
                  <CopyButton text={scan.policyYaml} label="Copy policy" />
                  <button className="quiet" onClick={() => download("config.yaml", scan.policyYaml, "text/yaml")}>Download config.yaml</button>
                </div>
              </div>
              <div className="policy-layout">
                <pre className="yaml" aria-label="Generated policy file">{scan.policyYaml}</pre>
                <div className="shim">
                  <h3>Try it on the C++ shim</h3>
                  <p>
                    The shim reads this file and chooses the algorithm, so applications never name one themselves. It runs
                    outside the browser. Save the policy as <code>config.yaml</code>, then run:
                  </p>
                  <pre className="cmd">{SHIM_COMMANDS}</pre>
                  <CopyButton text={SHIM_COMMANDS} label="Copy commands" />
                  <p className="note">The shim uses toy algorithms to demonstrate the mechanism. It is not secure cryptography.</p>
                </div>
              </div>
            </li>
          </>
        )}
      </ol>
    </div>
  );
}
