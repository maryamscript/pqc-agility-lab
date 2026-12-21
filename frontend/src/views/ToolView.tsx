import { hrefFor, TOOL_TABS, type ToolTab } from "../routes";
import PlanTab from "./tool/PlanTab";
import PolicyTab from "./tool/PolicyTab";
import ScanTab from "./tool/ScanTab";

const INTRO: Record<ToolTab, string> = {
  scan: "Scan code",
  plan: "Plan the migration",
  policy: "Get the policy file",
};

export default function ToolView({ tab }: { tab: ToolTab }) {
  return (
    <div className="tool">
      <header className="page-head">
        <h1 className="page-title">{INTRO[tab]}</h1>
        <nav className="subnav" aria-label="Tool">
          {TOOL_TABS.map((t) => (
            <a key={t.id} href={hrefFor("tool", t.id)} aria-current={t.id === tab ? "page" : undefined}>{t.label}</a>
          ))}
        </nav>
      </header>
      {tab === "scan" && <ScanTab />}
      {tab === "plan" && <PlanTab />}
      {tab === "policy" && <PolicyTab />}
    </div>
  );
}
