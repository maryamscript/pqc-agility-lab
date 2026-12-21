import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { scanProject } from "../../api";
import { DEMO_FILES, DEMO_NAME } from "../../demoProject";
import {
  aggregate, componentKey, download, keyLabel, levelText, migratedKeys, plural, rankComponents,
} from "../../lib";
import type { Component, Engine, ProjectScan } from "../../types";
import { CodeView, type Mark } from "../../components/CodeView";
import { CopyButton } from "../../components/CopyButton";
import { ExposurePanel, useExposure } from "../../components/ExposurePanel";
import { RiskChip } from "../../components/RiskChip";
import { ScheduleList } from "../../components/ScheduleList";
import { Segmented } from "../../components/Segmented";
import { Slider } from "../../components/Slider";

const SHIM_COMMANDS = `cd shim
cmake -S . -B build
cmake --build build
./build/pqc_shim_demo ../examples/config.yaml`;

export default function DemoSection() {
  const [engine, setEngine] = useState<Engine>("extended");
  const [dataValue, setDataValue] = useState(10);
  const [scan, setScan] = useState<ProjectScan | null>(null);
  const [busy, setBusy] = useState(false);
  const [rescoring, setRescoring] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [year, setYear] = useState(0);
  const [selected, setSelected] = useState(DEMO_FILES[0].path);
  const [focusLine, setFocusLine] = useState<number | null>(null);

  const token = useRef(0);
  const findRef = useRef<HTMLLIElement | null>(null);

  const components = scan?.components ?? [];
  const exposure = useExposure(scan ? components.length : null);
  const { perYear, migrationYears } = exposure;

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

  const ranked = useMemo(() => rankComponents(components), [components]);
  const migrated = useMemo(() => migratedKeys(components, perYear, year), [components, perYear, year]);

  useEffect(() => {
    if (year > migrationYears) setYear(migrationYears);
  }, [migrationYears, year]);

  const file = DEMO_FILES.find((f) => f.path === selected) ?? DEMO_FILES[0];
  const marks: Record<number, Mark> = {};
  for (const c of components.filter((x) => x.file === file.path)) {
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
      <div className="demo-top">
        <div>
          <p className="lead">
            Scan a made-up company codebase, {DEMO_NAME}, and follow the result to a finished policy file. Drag the
            sliders to see when the data becomes exposed.
          </p>
          <div className="cta-row">
            <button className="primary big" onClick={() => runScan(engine, dataValue, false)} disabled={busy}>
              {busy ? `Scanning ${DEMO_FILES.length} files` : scan ? "Run again" : "Run the demo"}
            </button>
            {scan && !busy && (
              <button className="link" onClick={() => findRef.current?.scrollIntoView({ behavior: "smooth" })}>
                See where the keys are
              </button>
            )}
          </div>
          {error && <p className="error" role="alert">{error}</p>}
        </div>
        <div className="hero-visual">
          <ExposurePanel state={exposure} />
        </div>
      </div>

      <ol className="steps">
        <li className="step" ref={findRef}>
          <div className="step-head">
            <div>
              <h3>Find the keys</h3>
              <p className="sub">
                {scan
                  ? `${components.length} quantum-vulnerable key${components.length === 1 ? "" : "s"} in ${scan.filesWithFindings} of ${DEMO_FILES.length} files, found in ${Math.round(scan.totalMs)} ms.`
                  : `${DEMO_FILES.length} files, not scanned yet.`}
              </p>
            </div>
            <Segmented label="Scanner" value={engine} onChange={setEngine}
              options={[
                { value: "extended", label: "Extended scanner", hint: "POST /cbom: recognises more OpenSSL calls" },
                { value: "basic", label: "Basic scanner", hint: "POST /scan: the original two C++ patterns" },
              ]} />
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
                <div>
                  <h3>Rank by risk</h3>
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
                      </button>
                    </li>
                  ))}
                </ul>
                <div className="rank-side">
                  <Slider label="How sensitive is the protected data?" value={dataValue} min={0} max={50}
                    hint="Raising it raises every score" onChange={setDataValue} disabled={engine === "basic"} />
                  {engine === "basic" && <p className="note">The basic scanner uses fixed scores.</p>}
                  <p className="formula">Risk = (10 × algorithm weight) + (data sensitivity × 1.5). Smaller RSA keys score higher.</p>
                </div>
              </div>
            </li>

            <li className="step">
              <div className="step-head">
                <div>
                  <h3>Plan the migration</h3>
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
                      hint="Fixed keys turn green in the ranking and the code" onChange={setYear} />
                  </div>
                  <ScheduleList components={components} perYear={perYear} year={year} />
                </div>
              )}
            </li>

            <li className="step">
              <div className="step-head">
                <div>
                  <h3>Protect with a policy</h3>
                  <p className="sub">
                    {scan.mode === "PQC_HYBRID"
                      ? "Vulnerable keys were found, so the policy asks for hybrid mode: a classical key and ML-KEM-768 together."
                      : "No vulnerable keys were found, so the policy stays classical."}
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
                  <h4>Try it on the C++ shim</h4>
                  <p>
                    The shim reads this file and picks the algorithm. It runs outside the browser. Save the policy as
                    config.yaml, then run:
                  </p>
                  <pre className="cmd">{SHIM_COMMANDS}</pre>
                  <CopyButton text={SHIM_COMMANDS} label="Copy commands" />
                  <p className="note">The shim uses toy algorithms and is not secure cryptography.</p>
                </div>
              </div>
            </li>
          </>
        )}
      </ol>
    </div>
  );
}
