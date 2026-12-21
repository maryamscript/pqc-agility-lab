import { describe, expect, it } from "vitest";
import { hrefFor, parseHash, titleFor } from "./routes";

describe("parseHash", () => {
  it("opens the home page by default", () => {
    for (const hash of ["", "#", "#/", "#/home", "#/nonsense"]) {
      expect(parseHash(hash).page).toBe("home");
    }
  });
  it("reads the tool tabs and falls back to scan", () => {
    expect(parseHash("#/tool/plan")).toEqual({ page: "tool", tab: "plan" });
    expect(parseHash("#/tool/policy")).toEqual({ page: "tool", tab: "policy" });
    expect(parseHash("#/tool")).toEqual({ page: "tool", tab: "scan" });
    expect(parseHash("#/tool/unknown")).toEqual({ page: "tool", tab: "scan" });
  });
  it("opens the showcase", () => {
    expect(parseHash("#/showcase").page).toBe("showcase");
  });
  it("keeps the old links working", () => {
    expect(parseHash("#/demo").page).toBe("showcase");
    expect(parseHash("#/benchmark").page).toBe("showcase");
    expect(parseHash("#/scanner")).toEqual({ page: "tool", tab: "scan" });
  });
});

describe("hrefFor and titleFor", () => {
  it("builds links that parse back to the same route", () => {
    for (const [page, tab] of [["home", undefined], ["tool", "plan"], ["tool", "policy"], ["showcase", undefined]] as const) {
      const route = parseHash(hrefFor(page, tab));
      expect(route.page).toBe(page);
      if (page === "tool") expect(route.tab).toBe(tab);
    }
  });
  it("gives every page its own title", () => {
    const titles = new Set([
      titleFor(parseHash("#/")), titleFor(parseHash("#/tool/scan")), titleFor(parseHash("#/tool/plan")),
      titleFor(parseHash("#/tool/policy")), titleFor(parseHash("#/showcase")),
    ]);
    expect(titles.size).toBe(5);
  });
});
