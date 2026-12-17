import { useEffect, useId, useRef, useState } from "react";
import type { Assessment } from "../types";
import { plural } from "../lib";

const MAX_W = 720;
const MIN_W = 300;
const H = 214;
const PAD_L = 14;
const PAD_R = 14;
const AXIS_Y = 176;
const BAR_Y = 88;
const BAR_H = 34;

/**
 * Mosca's inequality drawn as a timeline: migration time and the years the
 * data must stay secret are stacked, and a red line marks when quantum
 * computers can break RSA and ECC. Crossing the line means exposure.
 */
export function ExposureTimeline({ a, scanned }: { a: Assessment; scanned: boolean }) {
  const hatch = useId();
  const wrap = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(600);

  // Draw at the real pixel width so text keeps one readable size on every screen.
  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const measure = () => setW(Math.min(MAX_W, Math.max(MIN_W, Math.round(el.clientWidth))));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const migration = a.migration_years;
  const secret = a.shelf_life_years;
  const total = migration + secret;
  const crqc = a.years_to_crqc;

  const span = Math.max(30, Math.ceil((Math.max(total, crqc) + 2) / 5) * 5);
  const x = (years: number) => PAD_L + (years / span) * (W - PAD_L - PAD_R);

  const ticks: number[] = [];
  for (let t = 0; t <= span; t += 5) ticks.push(t);

  const migLabel = `Replace keys: ${plural(migration, "year")}`;
  const secLabel = `Data stays secret: ${plural(secret, "year")}`;
  const textWidth = (t: string) => t.length * 7 + 20;
  const migInside = x(migration) - x(0) >= textWidth(migLabel);
  const secInside = x(total) - x(migration) >= textWidth(secLabel);
  const migAbove = scanned && migration > 0 && !migInside;
  const outcomeX = a.at_risk ? x(crqc) : x(total);
  const outcomeRight = outcomeX > W - 140;

  // The red label: one line if it fits beside the line, otherwise two short lines.
  const fullLabel = `Quantum computers break RSA and ECC: year ${crqc}`;
  const roomRight = W - PAD_R - (x(crqc) + 8);
  const roomLeft = x(crqc) - 8 - PAD_L;
  const fullWidth = textWidth(fullLabel) - 20;
  const twoLines = roomRight < fullWidth && roomLeft < fullWidth;
  const lineWidth = twoLines ? 128 : fullWidth;
  const crqcLabelAnchor: "start" | "end" = roomRight >= lineWidth ? "start" : "end";
  const crqcLabelX = crqcLabelAnchor === "start" ? x(crqc) + 8 : x(crqc) - 8;

  const description = scanned
    ? `Timeline in years from today. Migration takes ${plural(migration, "year")}, then data must stay secret for ${plural(secret, "year")}, ` +
      `ending at year ${total}. Quantum computers arrive at year ${crqc}.`
    : `Timeline in years from today. Data must stay secret for ${plural(secret, "year")}. Quantum computers arrive at year ${crqc}.`;

  return (
    <div ref={wrap} className="timeline-wrap">
    <svg className="timeline" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={description}>
      <defs>
        <pattern id={hatch} width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <rect width="7" height="7" fill="var(--danger-soft)" />
          <line x1="0" y1="0" x2="0" y2="7" stroke="var(--danger)" strokeWidth="2.4" />
        </pattern>
      </defs>

      {/* axis */}
      <line x1={x(0)} x2={x(span)} y1={AXIS_Y} y2={AXIS_Y} className="axis" />
      {ticks.map((t) => (
        <g key={t}>
          <line x1={x(t)} x2={x(t)} y1={AXIS_Y} y2={AXIS_Y + 5} className="axis" />
          <text x={x(t)} y={AXIS_Y + 20} className="tick" textAnchor={t === 0 ? "start" : "middle"}>
            {t === 0 ? "Today" : `${t}`}
          </text>
        </g>
      ))}
      <text x={W - PAD_R} y={H - 4} className="tick" textAnchor="end">years from today</text>

      {/* the moment quantum computers arrive (drawn first, so labels sit on top of it) */}
      <line className="crqc" x1={x(crqc)} x2={x(crqc)} y1="30" y2={AXIS_Y} />

      {/* migration, then the time the data must stay secret */}
      <rect className="seg seg-migration" x={x(0)} y={BAR_Y} width={Math.max(0, x(migration) - x(0))} height={BAR_H} rx="5" />
      <rect className="seg seg-secret" x={x(migration)} y={BAR_Y} width={Math.max(0, x(total) - x(migration))} height={BAR_H} rx="5" />

      {/* exposure or margin */}
      {a.at_risk && (
        <rect className="seg" x={x(crqc)} y={BAR_Y + BAR_H + 8} width={Math.max(0, x(total) - x(crqc))} height="14" rx="3" fill={`url(#${hatch})`} />
      )}
      {!a.at_risk && scanned && (
        <rect className="seg seg-margin" x={x(total)} y={BAR_Y + BAR_H + 8} width={Math.max(0, x(crqc) - x(total))} height="14" rx="3" />
      )}

      {/* bar labels: inside the bar when they fit, above it when they do not */}
      {scanned && migration > 0 && (
        migInside ? (
          <text className="lab lab-on-dark" x={x(0) + 10} y={BAR_Y + BAR_H / 2 + 4.5}>{migLabel}</text>
        ) : (
          <text className="lab lab-halo" x={x(0) + 2} y={BAR_Y - 10}>{migLabel}</text>
        )
      )}
      {secInside ? (
        <text className="lab" x={x(migration) + 10} y={BAR_Y + BAR_H / 2 + 4.5}>{secLabel}</text>
      ) : (
        <text className="lab lab-halo" x={x(migration) + 2} y={migAbove ? BAR_Y - 30 : BAR_Y - 10}>{secLabel}</text>
      )}
      {scanned && (
        <text
          className={`lab lab-halo ${a.at_risk ? "lab-danger" : "lab-safe"}`}
          x={outcomeRight ? outcomeX - 7 : outcomeX + 7}
          textAnchor={outcomeRight ? "end" : "start"}
          y={BAR_Y + BAR_H + 40}
        >
          {a.at_risk ? `Exposed ${plural(a.exposure_years, "year")}` : a.slack_years > 0 ? `${plural(a.slack_years, "year")} to spare` : "No margin"}
        </text>
      )}

      {/* the moment quantum computers arrive */}
      <text className="crqc-label" x={crqcLabelX} textAnchor={crqcLabelAnchor} y={twoLines ? 10 : 20}>
        {twoLines ? (
          <>
            <tspan x={crqcLabelX}>Quantum computers</tspan>
            <tspan x={crqcLabelX} dy="15">arrive: year {crqc}</tspan>
          </>
        ) : (
          fullLabel
        )}
      </text>
    </svg>
    </div>
  );
}