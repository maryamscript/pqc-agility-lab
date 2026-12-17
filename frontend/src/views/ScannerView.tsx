import { useState } from "react";
import { scan } from "../api";
import { SCANNER_EXAMPLES } from "../demoProject";
import { download, keyLabel } from "../lib";
import type { Engine, Language, ScanResponse } from "../types";
import { CopyButton } from "../components/CopyButton";
import { RiskChip } from "../components/RiskChip";
import { Segmented } from "../components/Segmented";
import { Slider } from "../components/Slider";

type Tab = "findings" | "cbom" | "policy";
const MAX_SCORE = 40;

export default function ScannerView() {
  const [language, setLanguage] = useState<Language>(SCANNER_EXAMPLES[0].language);
  const [source, setSource] = useState(SCANNER_EXAMPLES[0].text);
  const [engine, setEngine] = useState<Engine>("extended");
  const [dataValue, setDataValue] = useState(10);
  const [exposure, setExposure] = useState(1.5);
  const [result, setResult] = useState<{ response: ScanResponse; ms: number; engine: Engine; language: Language } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<Tab>("findings");

  function loadExample(index: number) {
    const example = SCANNER_EXAMPLES[index];
    setLanguage(example.language);
    setSource(example.text);
    setResult(null);
    setError(null);
  }

  async function run() {
    setBusy(true);
    setError(null);
    try {
      const answer = await scan({
        source,
        language,
        filename: language === "python" ? "input.py" : "input.cpp",
        engine,
        dataValue,
        exposureWeight: exposure,
      });
      setResult({ ...answer, engine, language });
      setTab("findings");
    } catch (e) {
      setResult(null);
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const response = result?.response;
  const components = response?.cbom.components ?? [];
  const cbomJson = response ? JSON.stringify(response.cbom, null, 2) : "";

  return (
    <div className="page-grid">
      <section className="pane" aria-label="Code to scan">
        <h1 className="page-title">Scan your own code</h1>
        <p className="sub">Paste Python or C/C++ code. The scanner reads it as text and never runs it.</p>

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
                ? "Recognises more OpenSSL calls and lets you adjust the risk inputs."
                : "The original scanner: two C++ patterns and fixed risk inputs."}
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
            <p>Choose Scan code to list every RSA and elliptic-curve key, with a risk score and a policy file.</p>
          </div>
        )}

        {response && (
          <>
            <p className="summary">
              <strong>{response.cbom.summary.quantum_vulnerable}</strong> of {response.cbom.summary.total_findings} findings
              are quantum-vulnerable. Policy mode: <strong>{response.policy.crypto_mode}</strong>.
              <span className="muted"> Answered in {Math.round(result!.ms)} ms.</span>
            </p>

            {result!.engine === "basic" && result!.language === "cpp" && (
              <p className="note">
                The basic scanner recognises only two OpenSSL calls, so it can miss keys and report a classical policy for
                code that uses RSA or X25519. Try the extended scanner.
              </p>
            )}

            <div className="tabs" role="tablist">
              {([["findings", "Findings"], ["cbom", "CBOM (JSON)"], ["policy", "Policy (YAML)"]] as [Tab, string][]).map(([id, label]) => (
                <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}>{label}</button>
              ))}
            </div>

            {tab === "findings" && (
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
                        <span className="bar" aria-hidden="true">
                          <span className={`fill lvl-${c.risk.level.toLowerCase()}`} style={{ width: `${Math.min(100, (c.risk.score / MAX_SCORE) * 100)}%` }} />
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              )
            )}

            {tab === "cbom" && (
              <>
                <div className="actions end">
                  <CopyButton text={cbomJson} />
                  <button className="quiet" onClick={() => download("cbom.json", cbomJson, "application/json")}>Download cbom.json</button>
                </div>
                <pre className="yaml">{cbomJson}</pre>
              </>
            )}

            {tab === "policy" && (
              <>
                <div className="actions end">
                  <CopyButton text={response.policy_yaml} />
                  <button className="quiet" onClick={() => download("config.yaml", response.policy_yaml, "text/yaml")}>Download config.yaml</button>
                </div>
                <pre className="yaml">{response.policy_yaml}</pre>
              </>
            )}
          </>
        )}
      </section>
    </div>
  );
}
