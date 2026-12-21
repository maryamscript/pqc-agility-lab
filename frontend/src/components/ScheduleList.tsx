import { buildSchedule, keyLabel, migratedCount, yearsNeeded } from "../lib";
import type { Component } from "../types";

/**
 * Year-by-year plan. With real findings it names each key; with only a count
 * (the planner without a scan) it says how many keys are replaced each year.
 */
export function ScheduleList(props: { components?: Component[]; count?: number; perYear: number; year?: number }) {
  const rows = props.components
    ? buildSchedule(props.components, props.perYear).map((s) => ({
        year: s.year,
        text: s.migrated.map((c) => `${keyLabel(c)} (${c.file.split("/").pop()}:${c.line})`).join(", "),
        remaining: s.remaining,
      }))
    : countRows(props.count ?? 0, props.perYear);

  if (rows.length === 0) return <p className="empty-line">Nothing to migrate.</p>;

  return (
    <ol className="schedule">
      {rows.map((row) => (
        <li key={row.year} className={row.year === props.year ? "now" : props.year && row.year < props.year ? "past" : ""}>
          <span className="yr">Year {row.year}</span>
          <span className="items">{row.text}</span>
          <span className="left">{row.remaining === 0 ? "All done" : `${row.remaining} left`}</span>
        </li>
      ))}
    </ol>
  );
}

function countRows(total: number, perYear: number) {
  const years = yearsNeeded(total, perYear);
  const rows = [];
  let done = 0;
  for (let year = 1; year <= years; year += 1) {
    const target = migratedCount(total, perYear, year);
    const n = target - done;
    rows.push({ year, text: n === 0 ? "No key this year (the rate is below one a year)" : `Replace ${n} key${n === 1 ? "" : "s"}, highest risk first`, remaining: total - target });
    done = target;
  }
  return rows;
}
