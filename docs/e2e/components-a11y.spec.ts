/**
 * Accessibility and keyboard-only gate for every component page (#93).
 *
 * - Every page under /docs/components/* (discovered from the filesystem, so
 *   new component pages are covered automatically) plus the interactive SEP-24
 *   deposit flow is scanned with axe-core for WCAG 2.1 A/AA rules in both the
 *   dark and the light theme. Any critical or serious violation fails.
 * - Each page is walked with the Tab key only: focus must keep moving (no
 *   keyboard trap) and every focused element must show a focus indicator.
 * - Dialogs close with Escape and return focus to the control that opened them.
 *
 * Component-level keyboard and screen-reader behaviour (focus traps, aria-live
 * announcements for SSE/WebSocket updates, focus restoration) is covered in
 * __tests__/a11y/interactive-components.test.tsx.
 */

import fs from "node:fs";
import path from "node:path";
import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const COMPONENTS_DIR = path.join(__dirname, "..", "app", "[lang]", "docs", "components");

const componentPages = [
  "/docs/components",
  ...fs
    .readdirSync(COMPONENTS_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory() && fs.existsSync(path.join(COMPONENTS_DIR, d.name, "page.mdx")))
    .map((d) => `/docs/components/${d.name}`)
    .sort(),
];

/** Pages that render interactive components directly (DepositForm). */
const interactivePages = ["/en/sep24/deposit"];

const PAGES = [...componentPages, ...interactivePages];
const THEMES = ["dark", "light"] as const;
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
const BLOCKING_IMPACTS = new Set(["critical", "serious"]);
/** Upper bound on Tab presses per page; enough to cross header, sidebar and content. */
const MAX_TABS = 60;

async function applyTheme(page: Page, theme: (typeof THEMES)[number]) {
  await page.emulateMedia({ colorScheme: theme });
  await page.evaluate((t) => {
    document.documentElement.classList.toggle("dark", t === "dark");
    document.documentElement.style.colorScheme = t;
  }, theme);
}

async function open(page: Page, pagePath: string) {
  const response = await page.goto(pagePath);
  expect(response?.status(), `${pagePath} should load`).toBeLessThan(400);
  await page.waitForLoadState("load");
  await expect(page.locator("main").first()).toBeVisible();
}

function describeViolations(violations: { id: string; impact?: string | null; help: string; nodes: { target: unknown }[] }[]) {
  return violations
    .map((v) => `${v.impact}: ${v.id} — ${v.help}\n    ${v.nodes.map((n) => JSON.stringify(n.target)).slice(0, 5).join("\n    ")}`)
    .join("\n");
}

test.describe("Component pages: WCAG 2.1 AA (critical/serious = 0)", () => {
  for (const pagePath of PAGES) {
    for (const theme of THEMES) {
      test(`${pagePath} [${theme}]`, async ({ page }) => {
        await open(page, pagePath);
        await applyTheme(page, theme);

        const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
        const blocking = results.violations.filter((v) => BLOCKING_IMPACTS.has(v.impact ?? ""));
        expect(blocking, describeViolations(blocking)).toEqual([]);
      });
    }
  }
});

test.describe("Component pages: keyboard-only navigation", () => {
  for (const pagePath of PAGES) {
    test(`${pagePath} can be traversed with Tab without traps`, async ({ page }) => {
      await open(page, pagePath);

      const seen: string[] = [];
      let previous = "";
      let stuck = 0;
      for (let i = 0; i < MAX_TABS; i++) {
        await page.keyboard.press("Tab");
        const focus = await page.evaluate(() => {
          const el = document.activeElement as HTMLElement | null;
          if (!el || el === document.body) return null;
          // The Next.js dev-tools indicator only exists under `next dev`.
          if (el.tagName.toLowerCase() === "nextjs-portal") return { id: "nextjs-portal", indicator: true, hidden: false, devOnly: true };
          const style = getComputedStyle(el);
          const rect = el.getBoundingClientRect();
          const indicator =
            (style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0) ||
            style.boxShadow !== "none" ||
            // Elements styled with a visible border change on focus-visible.
            el.matches(":focus-visible") && style.outlineStyle === "auto";
          const id = [
            el.tagName.toLowerCase(),
            el.id && `#${el.id}`,
            el.getAttribute("aria-label") && `[${el.getAttribute("aria-label")}]`,
            (el.textContent ?? "").trim().slice(0, 30),
            `@${Math.round(rect.x)},${Math.round(rect.y)}`,
          ]
            .filter(Boolean)
            .join(" ");
          return { id, indicator, hidden: rect.width === 0 && rect.height === 0 };
        });

        if (focus && "devOnly" in focus) continue;
        if (!focus) {
          // Focus left the document (wrapped past the last element): done.
          if (seen.length > 0) break;
          continue;
        }
        expect(focus.hidden, `focused element must be visible: ${focus.id}`).toBe(false);
        expect(focus.indicator, `focused element must show a focus indicator: ${focus.id}`).toBe(true);

        stuck = focus.id === previous ? stuck + 1 : 0;
        expect(stuck, `keyboard trap: Tab stayed on ${focus.id}`).toBeLessThan(2);
        previous = focus.id;
        if (seen.length > 0 && focus.id === seen[0]) break; // wrapped around
        seen.push(focus.id);
      }

      expect(seen.length, "page should expose focusable controls").toBeGreaterThan(0);
      // The first Tab stop is the skip link, so keyboard users can bypass navigation.
      expect(seen[0]).toMatch(/skip to main content/i);
    });
  }

  test("skip link moves focus to the main content", async ({ page }) => {
    await open(page, "/docs/components");
    await page.keyboard.press("Tab");
    await page.keyboard.press("Enter");
    const inMain = await page.evaluate(() => {
      const main = document.querySelector("main");
      return !!main && (main === document.activeElement || main.contains(document.activeElement) || location.hash === `#${main.id}`);
    });
    expect(inMain).toBe(true);
  });

  test("mobile navigation drawer: Escape closes it and focus returns to the menu button", async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 667 });
    await open(page, "/docs/components");

    const menuButton = page.getByRole("button", { name: /open navigation menu/i });
    await menuButton.focus();
    await page.keyboard.press("Enter");
    const drawer = page.getByRole("dialog", { name: /mobile navigation/i });
    await expect(drawer).toBeVisible();

    // Focus moves into the drawer and stays there while tabbing.
    for (let i = 0; i < 15; i++) {
      await page.keyboard.press("Tab");
      const inside = await drawer.evaluate((node) => node.contains(document.activeElement));
      expect(inside, "focus must stay inside the open drawer").toBe(true);
    }

    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(menuButton).toBeFocused();
  });
});
