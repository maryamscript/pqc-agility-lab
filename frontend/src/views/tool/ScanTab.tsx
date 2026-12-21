import { useState } from "react";
import { scan } from "../../api";
import { SCANNER_EXAMPLES } from "../../demoProject";
import { download, keyLabel } from "../../lib";
import { hrefFor } from "../../routes";
import { useShared } from "../../state";
import type { Engine, Language } from "../../types";
import { CopyButton } from "../../components/CopyButton";
import { RiskChip } from "../../components/RiskChip";
import { Segmented } from "../../components/Segmented";
import { Slider } from "../../components/Slider";

type View = "findings" | "cbom";

export default function ScanTab() {
  const { scan: record, setScan } = useShared();
  const [language, setLanguage] = useState<Language>(record?.language ?? SCANNER_EXAMPLES[0].language);
  const [source, setSource] = useState(SCANNER_EXAMPLES[0].text);
  const [engine, setEngine] = useState<Engine>(record?.engine ?? "extended");
  const [dataValue, setDataValue] = useState(10);
  const [exposure, setExposure] = useState(1.5);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [view, setView] = useState<View>("findings");

  function loadExample(index: number) {
    const example = SCANNER_EXAMPLES[index];
    setLanguage(example.language);
    setSource(example.text);
    setError(null);
  }

  async function run() {
    setBusy(true);
    setError(null);
    const filename = language === "python" ? "input.py" : "input.cpp";
    try {
      const answer = await scan({ source, language, filename, engine, dataValue, exposureWeight: exposure });
      setScan({ ...answer, engine, language, filename });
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
        <textarea id="source" spellCheck={false} value={source} onChange={(e) => setSource(e.target.value)} />

        <div className="settings">
          <div className="engine-row">
            <Segmented label="Scanner" value={engine} onChange={setEngine}
              options={[
                { value: "extended", label: "Extended scanner", hint: "POST /cbom" },
                { value: "basic", label: "Basic scanner", hint: "POST /scan" },
              ]} />
            <small>
              {engine === "extended"
                ? "Knows more OpenSSL calls and lets you adjust the risk inputs."
                : "Knows two C++ patterns and uses fixed risk inputs."}
            </small>
          </div>
          <Slider label="Data sensitivity" value={dataValue} min={0} max={50} disabled={engine === "basic"} onChange={setDataValue} />
          <Slider label="Exposure weight" value={exposure} min={0} max={5} step={0.5} disabled={engine === "basic"}
            format={(v) => v.toFixed(1)} onChange={setExposure} />
        </div>

        <button className="primary" onClick={run} disabled={busy || !source.trim()}>
          {busy ? "Scanning" : "Scan code"}
        </button>
      </section>

      <section className="pane results" aria-label="Results" aria-live="polite">
        {error && <p className="error" role="alert">{error}</p>}

        {!response && !error && (
          <div className="empty">
            <h2>No results yet</h2>
            <p>Scan some code to list its RSA and elliptic-curve keys.</p>
          </div>
        )}

        {response && record && (
          <>
            <p className="summary">
              <strong>{response.cbom.summary.quantum_vulnerable}</strong> of {response.cbom.summary.total_findings} findings
              are quantum-vulnerable. Policy mode: <strong>{response.policy.crypto_mode}</strong>.
              <span className="muted"> Answered in {Math.round(record.ms)} ms.</span>
            </p>

            {record.engine === "basic" && record.language === "cpp" && (
              <p className="note">
                The basic scanner knows only two OpenSSL calls and can miss keys. Try the extended scanner.
              </p>
            )}

            <div className="tabs" role="tablist">
              {([["findings", "Findings"], ["cbom", "CBOM (JSON)"]] as [View, string][]).map(([id, label]) => (
                <button key={id} role="tab" aria-selected={view === id} onClick={() => setView(id)}>{label}</button>
              ))}
            </div>

            {view === "findings" && (
              components.length === 0 ? (
                <p className="empty-line">No RSA or elliptic-curve key generation found in this code.</p>
              ) : (
                <ul className="ranking">
                  {components.map((c, i) => (
                    <li key={i}>
                      <div className="row-static">
                        <span className="what">{keyLabel(c)}</span>
                        <span className="where">line {c.line}, {c.library}: {c.evidence}</span>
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
