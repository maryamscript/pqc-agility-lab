import { useState } from "react";
import { scan } from "../../api";
import { SCANNER_EXAMPLES } from "../../demoProject";
import { download, guessLanguage, keyLabel, usageText } from "../../lib";
import { hrefFor } from "../../routes";
import { useShared } from "../../state";
import type { Language } from "../../types";
import { CopyButton } from "../../components/CopyButton";
import { RiskChip } from "../../components/RiskChip";
import { Segmented } from "../../components/Segmented";
import { Slider } from "../../components/Slider";

type View = "findings" | "cbom";

export default function ScanTab() {
  const { scan: record, setScan, draft, setDraft } = useShared();
  const { source, language } = draft;
  const setLanguage = (next: Language) => setDraft({ source, language: next });
  // undefined = let the backend's risk rules decide
  const [dataValue, setDataValue] = useState<number | undefined>();
  const [exposure, setExposure] = useState<number | undefined>();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [view, setView] = useState<View>("findings");

  function loadExample(index: number) {
    const example = SCANNER_EXAMPLES[index];
    setDraft({ source: example.text, language: example.language });
    setError(null);
  }

  async function run() {
    setBusy(true);
    setError(null);
    const filename = language === "python" ? "input.py" : "input.cpp";
    try {
      const answer = await scan({ source, language, filename, dataValue, exposureWeight: exposure });
      setScan({ ...answer, language, filename });
      setView("findings");
    } catch (e) {
      setScan(null);
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const response = record?.response;
  const components = response?.cbom.components ?? [];
  const guess = guessLanguage(source);
  const wrongLanguage = guess !== null && guess !== language;
  const cbomJson = response ? JSON.stringify(response.cbom, null, 2) : "";

  return (
    <div className="page-grid">
      <section className="pane" aria-label="Code to scan">
        <p className="sub first">Paste Python or C/C++ code. It is read as text and never run.</p>

        <div className="toolbar">
          <label className="select">
            <span>Example</span>
            <select defaultValue="" onChange={(e) => e.target.value !== "" && loadExample(Number(e.target.value))}>
              <option value="" disabled>Choose one</option>
              {SCANNER_EXAMPLES.map((ex, i) => <option key={ex.label} value={i}>{ex.label}</option>)}
            </select>
          </label>
          <Segmented label="Language" value={language} onChange={setLanguage}
            options={[{ value: "python", label: "Python" }, { value: "cpp", label: "C / C++" }]} />
        </div>

        <label htmlFor="source" className="hidden">Source code</label>
        <textarea id="source" spellCheck={false} value={source} onChange={(e) => setDraft({ source: e.target.value, language })} />

        <div className="settings">
          <Slider label="Data sensitivity" value={dataValue ?? 50} min={0} max={100} step={10}
            format={(v) => (dataValue === undefined ? "Automatic" : `${v / 10} of 10`)} onChange={setDataValue} />
          <Slider label="Exposure to outsiders" value={exposure ?? 6} min={0} max={10}
            format={(v) => (exposure === undefined ? "Automatic" : `${v} of 10`)} onChange={setExposure} />
          {(dataValue !== undefined || exposure !== undefined) && (
            <button className="link" onClick={() => { setDataValue(undefined); setExposure(undefined); }}>Back to automatic</button>
          )}
        </div>

        {wrongLanguage && (
          <p className="error" role="alert">
            This looks like {guess === "python" ? "Python" : "C or C++"}, but {language === "python" ? "Python" : "C / C++"} is
            selected, so keys could be missed.{" "}
            <button className="link" onClick={() => setLanguage(guess)}>Switch language</button>
          </p>
        )}

        <button className="primary" onClick={run} disabled={busy || !source.trim()}>
          {busy ? "Scanning" : "Scan code"}
        </button>
      </section>

      <section className="pane results" aria-label="Results" aria-live="polite">
        {error && <p className="error" role="alert">{error}</p>}

        {!response && !error && (
          <div className="empty">
            <h2>No results yet</h2>
            <p>Scan some code to list the keys quantum computers can break.</p>
          </div>
        )}

        {response && record && (
          <>
            <p className="summary">
              <strong>{response.cbom.summary.quantum_vulnerable}</strong> of {response.cbom.summary.total_findings} findings
              are quantum-vulnerable. Policy mode: <strong>{response.policy.crypto_mode}</strong>.
              <span className="muted"> Answered in {Math.round(record.ms)} ms.</span>
            </p>

            <div className="tabs" role="tablist">
              {([["findings", "Findings"], ["cbom", "CBOM (JSON)"]] as [View, string][]).map(([id, label]) => (
                <button key={id} role="tab" aria-selected={view === id} onClick={() => setView(id)}>{label}</button>
              ))}
            </div>

            {view === "findings" && (
              components.length === 0 ? (
                <p className="empty-line">No quantum-vulnerable keys found in this code.</p>
              ) : (
                <ul className="ranking">
                  {components.map((c, i) => (
                    <li key={i}>
                      <div className="row-static">
                        <span className="what">{keyLabel(c)}</span>
                        <span className="where">line {c.line}, {usageText(c)}, {c.library}: {c.evidence}</span>
                        <span className="score">{c.risk.score}</span>
                        <RiskChip level={c.risk.level} />
                      </div>
                    </li>
                  ))}
                </ul>
              )
            )}

            {view === "cbom" && (
              <>
                <div className="actions end">
                  <CopyButton text={cbomJson} />
                  <button className="quiet" onClick={() => download("cbom.json", cbomJson, "application/json")}>Download cbom.json</button>
                </div>
                <pre className="yaml">{cbomJson}</pre>
              </>
            )}

            <div className="next">
              <span>Next:</span>
              <a className="secondary" href={hrefFor("tool", "plan")}>Plan the migration</a>
              <a className="secondary" href={hrefFor("tool", "policy")}>Get the policy file</a>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
