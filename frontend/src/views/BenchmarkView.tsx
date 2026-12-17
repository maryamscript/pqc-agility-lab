import { useState } from "react";
import { benchmark } from "../api";
import type { BenchmarkResponse } from "../types";

const NAMES: Record<string, string> = {
  python: "Python scanner",
  cpp_extended: "C/C++ extended scanner",
  cpp_basic: "C/C++ basic scanner",
};

function prettyName(raw: string): string {
  const text = raw.replace(/^py_/, "").replace(/_/g, " ").replace(/\brsa\b/g, "RSA");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export default function BenchmarkView() {
  const [includeCrypto, setIncludeCrypto] = useState(false);
  const [data, setData] = useState<{ result: BenchmarkResponse; ms: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      setData(await benchmark(includeCrypto));
    } catch (e) {
      setData(null);
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const result = data?.result;
  const sizes = result ? Array.from(new Set(result.throughput.map((r) => r.keys))) : [];
  const scanners = result ? Object.keys(result.accuracy.by_scanner) : [];
  const slowest = result ? Math.max(...result.throughput.map((r) => r.median_ms)) : 1;

  return (
    <div className="single">
      <h1 className="page-title">How accurate and how fast is the scanner?</h1>
      <p className="sub">
        Runs the built-in benchmark on the backend: a small set of labelled code snippets for accuracy, and generated
        files of growing size for speed.
      </p>

      <div className="toolbar">
        <button className="primary" onClick={run} disabled={busy}>{busy ? "Running benchmark" : "Run benchmark"}</button>
        <label className="check-row">
          <input type="checkbox" checked={includeCrypto} onChange={(e) => setIncludeCrypto(e.target.checked)} />
          Also time RSA and elliptic-curve key generation (a few seconds longer)
        </label>
      </div>

      {error && <p className="error" role="alert">{error}</p>}

      {result && (
        <div className="bench" aria-live="polite">
          <section>
            <h2>Accuracy</h2>
            <p className="sub">
              {result.accuracy.cases} labelled snippets. Precision is how many reported keys were real; recall is how
              many real keys were found.
            </p>
            <table>
              <thead>
                <tr><th>Scanner</th><th>Found</th><th>Missed</th><th>False alarms</th><th>Precision</th><th>Recall</th></tr>
              </thead>
              <tbody>
                {scanners.map((s) => {
                  const a = result.accuracy.by_scanner[s];
                  return (
                    <tr key={s}>
                      <th scope="row">{NAMES[s] ?? s}</th>
                      <td>{a.tp}</td><td>{a.fn}</td><td>{a.fp}</td>
                      <td>{a.precision.toFixed(2)}</td>
                      <td><span className="meter"><span style={{ width: `${a.recall * 100}%` }} /></span>{a.recall.toFixed(2)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <p className="note">
              These snippets were written by the same team as the scanners, so this is a regression check, not proof
              of accuracy on real-world code. The basic C/C++ scanner misses keys because it only knows two OpenSSL calls.
            </p>
          </section>

          <section>
            <h2>Speed</h2>
            <p className="sub">Median time to scan a file, in milliseconds, as the number of keys grows.</p>
            <table>
              <thead>
                <tr><th>Scanner</th>{sizes.map((k) => <th key={k}>{k.toLocaleString()} keys</th>)}</tr>
              </thead>
              <tbody>
                {scanners.map((s) => (
                  <tr key={s}>
                    <th scope="row">{NAMES[s] ?? s}</th>
                    {sizes.map((k) => {
                      const row = result.throughput.find((r) => r.scanner === s && r.keys === k);
                      return (
                        <td key={k}>
                          {row ? (
                            <>
                              <span className="meter slow"><span style={{ width: `${Math.max(2, (row.median_ms / slowest) * 100)}%` }} /></span>
                              {row.median_ms.toFixed(1)}
                            </>
                          ) : "-"}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section>
            <h2>What the scanners cannot see</h2>
            <ul className="limits">
              {result.accuracy.known_limitations.map((l) => (
                <li key={l.name}>
                  <strong>{prettyName(l.name)}.</strong> {l.why}
                  {l.handled_correctly ? " (Now handled.)" : ""}
                </li>
              ))}
            </ul>
          </section>

          {result.crypto && (
            <section>
              <h2>Key generation time</h2>
              <table>
                <thead><tr><th>Operation</th><th>Median</th></tr></thead>
                <tbody>
                  {Object.entries(result.crypto).map(([name, v]) => (
                    <tr key={name}>
                      <th scope="row">{name}</th>
                      <td>{v.median_ms !== undefined ? `${v.median_ms} ms (${v.runs} runs)` : `Not measured: ${v.skipped}`}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          <p className="muted">
            Measured on {result.environment.platform}, Python {result.environment.python}. Timings change from machine to machine.
          </p>
        </div>
      )}
    </div>
  );
}
