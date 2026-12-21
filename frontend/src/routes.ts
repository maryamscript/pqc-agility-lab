// Hash-based routes: #/ (home), #/tool/scan|plan|policy, #/showcase.
// Old links (#/demo, #/scanner, #/benchmark) still work.

export type Page = "home" | "tool" | "showcase";
export type ToolTab = "scan" | "plan" | "policy";

export interface Route {
  page: Page;
  tab: ToolTab;
}

export const TOOL_TABS: { id: ToolTab; label: string }[] = [
  { id: "scan", label: "Scan code" },
  { id: "plan", label: "Plan migration" },
  { id: "policy", label: "Policy file" },
];

export const NAV: { page: Page; label: string }[] = [
  { page: "home", label: "Home" },
  { page: "tool", label: "Tool" },
  { page: "showcase", label: "Showcase" },
];

export function parseHash(hash: string): Route {
  const [first, second] = hash.replace(/^#\/?/, "").split("/").filter(Boolean);

  if (first === "tool") {
    const tab = TOOL_TABS.find((t) => t.id === second)?.id ?? "scan";
    return { page: "tool", tab };
  }
  if (first === "showcase" || first === "demo" || first === "benchmark") {
    return { page: "showcase", tab: "scan" };
  }
  if (first === "scanner") return { page: "tool", tab: "scan" };
  return { page: "home", tab: "scan" };
}

export function hrefFor(page: Page, tab?: ToolTab): string {
  if (page === "home") return "#/";
  if (page === "tool") return `#/tool/${tab ?? "scan"}`;
  return "#/showcase";
}

export function titleFor(route: Route): string {
  const base = "PQC Agility Lab";
  if (route.page === "home") return base;
  if (route.page === "showcase") return `Showcase | ${base}`;
  const tab = TOOL_TABS.find((t) => t.id === route.tab)?.label ?? "Tool";
  return `${tab} | ${base}`;
}
