import type { Level } from "../types";
import { levelText } from "../lib";

/** Risk level as words plus colour, so it never depends on colour alone. */
export function RiskChip({ level }: { level: Level }) {
  return <span className={`chip lvl-${level.toLowerCase()}`}>{levelText(level)}</span>;
}
