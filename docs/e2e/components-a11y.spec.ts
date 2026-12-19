/**
 * Accessibility gate for every interactive component page (#93).
 *
 * For each page under /docs/components/* (discovered from the file system,
 * so new components are covered automatically) and each content page that
 * embeds an interactive component:
 *
 * - axe-core WCAG 2.1 AA scan with zero critical or serious violations, in
 *   both the dark theme and the light theme (the `dark` class removed), so
 *   colour contrast is enforced for both;
 * - keyboard-only walk: Tab reaches the skip link first, every focused
 *   element is visible, and focus keeps moving (no keyboard trap);
 * - pages with asynchronous or real-time content expose a live region.
 *
 * Modal behaviour (focus moves in, Tab is trapped, Escape dismisses, focus
 * returns to the opener) is checked on the mobile navigation drawer.
 */
import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const COMPONENTS_DIR = join(__dirname, "..", "app", "[lang]", "docs", "components");

const COMPONENT_PAGES = [
  "/docs/components",
  ...readdirSync(COMPONENTS_DIR)
    .filter((entry) => statSync(join(COMPONENTS_DIR, entry)).isDirectory())
    .sort()
    .map((slug) => `/docs/components/${slug}`),
];

/** Content pages that embed interactive components. */
const INTERACTIVE_PAGES = [
  "/docs/api/overview", // ApiPlayground
  "/docs/api/holders", // CapTableVisualizer
  "/docs/prospectus-viewer", // LazyProspectusViewer
  "/docs/web-app", // IssuerWizard
  "/docs/integration", // WasmDisassembler, GasVisualizer
  "/docs/compliance-guide", // ExemptionChecker, ComplianceMatrix
  "/docs/token-economics", // TokenEconomicsSimulator
  "/sep24/deposit?transaction_id=a11y-test&token=a11y-test", // DepositForm
];

/** Pages whose components update asynchronously and must announce it. */
const LIVE_REGION_PAGES = [
  "/docs/api/holders",
  "/docs/components/event-explorer",
  "/docs/token-economics",
  "/sep24/deposit?transaction_id=a11y-test&token=a11y-test",
];

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
const BLOCKING_IMPACTS = new Set(["critical", "serious"]);

type Theme = "dark" | "light";

async function open(page: Page, path: string) {
  // Not "networkidle": some simulators keep a connection open.
  await page.goto(path, { waitUntil: "load" });
  await page.locator("main").first().waitFor();
  await page.waitForTimeout(500); // let client components hydrate
}

async function setTheme(page: Page, theme: Theme) {
  await page.evaluate((t) => {
    document.documentElement.classList.toggle("dark", t === "dark");
    document.documentElement.style.colorScheme = t;
  }, theme);
}

async function blockingViolations(page: Page) {
  const results = await new AxeBuilder({ page })
    .withTags(WCAG_TAGS)
    // Next.js dev overlay, only present under `next dev`.
    .exclude("nextjs-portal")
    .analyze();
  return results.violations
    .filter((v) => BLOCKING_IMPACTS.has(v.impact ?? ""))
    .map((v) => ({ id: v.id, impact: v.impact, help: v.help, targets: v.nodes.map((n) => n.target.join(" ")) }));
}

for (const path of [...COMPONENT_PAGES, ...INTERACTIVE_PAGES]) {
  test.describe(`a11y ${path}`, () => {
    test("no critical/serious WCAG 2.1 AA violations in dark and light themes", async ({ page }) => {
      await open(page, path);
      for (const theme of ["dark", "light"] as const) {
        await setTheme(page, theme);
        expect(await blockingViolations(page), `${theme} theme`).toEqual([]);
      }
    });

    test("keyboard-only navigation: skip link first, visible focus, no trap", async ({ page }) => {
      await open(page, path);

      await page.keyboard.press("Tab");
      await expect(page.locator(":focus")).toHaveText(/skip to main content/i);

      const seen: string[] = [];
      for (let i = 0; i < 25; i++) {
        await page.keyboard.press("Tab");
        const focused = await page.evaluate(() => {
          const el = document.activeElement as HTMLElement | null;
          if (!el || el === document.body) return null;
          const rect = el.getBoundingClientRect();
          const style = getComputedStyle(el);
          return {
            key: `${el.tagName}#${el.id}.${el.getAttribute("aria-label") ?? ""}:${el.textContent?.trim().slice(0, 30) ?? ""}@${Math.round(rect.x)},${Math.round(rect.y + window.scrollY)}`,
            visible: rect.width > 0 && rect.height > 0 && style.visibility !== "hidden" && !el.closest("[aria-hidden='true']"),
          };
        });
        if (!focused) break; // focus left the document: no trap
        expect(focused.visible, `focused element is visible: ${focused.key}`).toBe(true);
        seen.push(focused.key);
      }
      // A trap shows up as focus cycling between one or two elements.
      if (seen.length >= 10) {
        expect(new Set(seen.slice(-10)).size, `focus keeps moving: ${seen.slice(-10).join(" → ")}`).toBeGreaterThan(2);
      }
    });
  });
}

for (const path of LIVE_REGION_PAGES) {
  test(`a11y ${path} announces asynchronous updates through a live region`, async ({ page }) => {
    await open(page, path);
    const live = page.locator('[aria-live="polite"], [aria-live="assertive"], [role="status"], [role="alert"], [role="log"]');
    expect(await live.count()).toBeGreaterThan(0);
  });
}

test("mobile navigation drawer: focus moves in, Tab is trapped, Escape closes and restores focus", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 667 });
  await open(page, "/docs/getting-started");

  const toggle = page.getByRole("button", { name: /open navigation menu/i });
  await expect(toggle).toHaveCount(1);
  await toggle.click();

  const drawer = page.getByRole("dialog", { name: /mobile navigation/i });
  await expect(drawer).toBeVisible();
  await expect(drawer).toHaveAttribute("aria-modal", "true");
  expect(await drawer.evaluate((el) => el.contains(document.activeElement))).toBe(true);

  for (let i = 0; i < 40; i++) {
    await page.keyboard.press("Tab");
    expect(await drawer.evaluate((el) => el.contains(document.activeElement)), `Tab ${i + 1} stays in the drawer`).toBe(true);
  }
  await page.keyboard.press("Shift+Tab");
  expect(await drawer.evaluate((el) => el.contains(document.activeElement))).toBe(true);

  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(toggle).toBeFocused();
});
