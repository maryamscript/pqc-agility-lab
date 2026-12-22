import { useState } from "react";
import { hrefFor } from "../../routes";
import { useShared } from "../../state";
import { vulnerableOf } from "../../lib";
import { ExposurePanel, useExposure } from "../../components/ExposurePanel";
import { ScheduleList } from "../../components/ScheduleList";

export default function PlanTab() {
  const { scan } = useShared();
  const found = scan ? vulnerableOf(scan.response.cbom.components, scan.filename) : null;

  const [useScan, setUseScan] = useState(true);
  const [manual, setManual] = useState(9);

  const fromScan = found !== null && useScan;
  const keys = fromScan ? found.length : manual;
  const state = useExposure(keys);

  return (
    <div className="plan">
      <div className="plan-intro">
        <p className="sub first">
          Set how long your data must stay secret and when you expect quantum computers. The timeline shows whether the
          migration finishes in time.
        </p>

        <div className="source-box">
          {found !== null ? (
            <>
              <p>
                <strong>Using your latest scan:</strong> {found.length} quantum-vulnerable finding{found.length === 1 ? "" : "s"} in{" "}
                {scan!.filename}. A key that is created in one place and used in another counts as two.
              </p>
              <label className="check-row">
                <input type="checkbox" checked={!useScan} onChange={(e) => setUseScan(!e.target.checked)} />
                Use a number I choose instead
              </label>
            </>
          ) : (
            <p>
              No scan yet, so the plan uses a number you choose.{" "}
              <a href={hrefFor("tool", "scan")}>Scan some code</a> to use real findings.
            </p>
          )}

          {!fromScan && (
            <label className="number-field">
              <span>Keys to replace</span>
              <input type="number" min={0} max={500} value={manual}
                onChange={(e) => setManual(Math.max(0, Math.min(500, Math.floor(Number(e.target.value) || 0))))} />
            </label>
          )}
        </div>
      </div>

      <div className="plan-grid">
        <div className="hero-visual">
          <ExposurePanel state={state} />
        </div>
        <div>
          <h2 className="small-title">Year by year</h2>
          <p className="sub first">Riskiest keys first</p>
          <ScheduleList components={fromScan ? found! : undefined} count={keys} perYear={state.perYear} />
        </div>
      </div>
    </div>
  );
}
