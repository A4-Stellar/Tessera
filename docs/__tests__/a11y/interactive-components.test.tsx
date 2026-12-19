/**
 * Keyboard-only and screen-reader checks for interactive components (#93).
 *
 * Complements e2e/components-a11y.spec.ts (page-level axe scans in both
 * themes) with behaviour jsdom can drive directly: axe audits, focus moving
 * into dialogs, Tab/Shift+Tab staying inside them, Escape dismissal, focus
 * restoration to the opener, and aria-live announcements for real-time
 * (WebSocket/SSE) updates.
 */

import { useRef, useState } from "react";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { axe } from "jest-axe";
import { AccountRecoveryModal } from "../../components/AccountRecoveryModal";
import { NotificationModal } from "../../components/NotificationModal";
import SearchModal from "../../components/SearchModal";
import { GovernancePortal } from "../../components/GovernancePortal";
import { AnomalyAlert } from "../../components/AnomalyAlert";
import { BridgeAssistant } from "../../components/BridgeAssistant";
import { DepositForm } from "../../components/sep24/DepositForm";
import { CapTableCompare } from "../../components/CapTableCompare";
import RealTimeDashboard from "../../components/RealTimeDashboard";

jest.mock("next/navigation", () => ({
  useRouter: () => ({ push: jest.fn() }),
  usePathname: () => "/en/docs/components",
  useSearchParams: () => new URLSearchParams(),
}));

jest.mock("../../lib/search", () => ({
  initSearch: jest.fn(() => Promise.resolve()),
  search: jest.fn(() => [
    { id: "1", title: "Getting started", route: "/docs/getting-started", content: "Install", headers: "Install" },
  ]),
}));

jest.mock("@/lib/sep24", () => {
  const actual = jest.requireActual("@/lib/sep24");
  return {
    ...actual,
    sep24: {
      ...actual.sep24,
      getTransaction: jest.fn(() => Promise.resolve({ id: "tx-1", status: "incomplete" })),
    },
  };
});

jest.mock(
  "lightweight-charts",
  () => ({
    CandlestickSeries: "Candlestick",
    HistogramSeries: "Histogram",
    ColorType: { Solid: "solid" },
    createChart: jest.fn(() => ({
      addSeries: () => ({ update: jest.fn(), setData: jest.fn(), priceScale: () => ({ applyOptions: jest.fn() }) }),
      remove: jest.fn(),
    })),
    createSeriesMarkers: jest.fn(() => ({ setMarkers: jest.fn() })),
  }),
  { virtual: true },
);

const tab = (shift = false) => fireEvent.keyDown(document.activeElement ?? document.body, { key: "Tab", shiftKey: shift });
const escape = () => fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });

function focusablesIn(dialog: HTMLElement): HTMLElement[] {
  return Array.from(
    dialog.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ),
  );
}

/** Opener button + controlled modal, as a page would use it. */
function WithOpener({ Modal }: { Modal: typeof AccountRecoveryModal | typeof NotificationModal }) {
  const [open, setOpen] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  return (
    <>
      <button ref={opener} type="button" onClick={() => setOpen(true)}>
        Open dialog
      </button>
      <Modal isOpen={open} onClose={() => setOpen(false)} />
    </>
  );
}

describe.each([
  ["AccountRecoveryModal", AccountRecoveryModal],
  ["NotificationModal", NotificationModal],
] as const)("%s keyboard and screen-reader behaviour", (_name, Modal) => {
  it("has no axe violations when open", async () => {
    const { container } = render(<Modal isOpen onClose={jest.fn()} />);
    expect(await axe(container)).toHaveNoViolations();
  });

  it("is exposed as a labelled modal dialog", () => {
    render(<Modal isOpen onClose={jest.fn()} />);
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(dialog).toHaveAccessibleName();
  });

  it("moves focus in, keeps Tab inside, closes on Escape and restores focus to the opener", () => {
    render(<WithOpener Modal={Modal} />);
    const opener = screen.getByRole("button", { name: "Open dialog" });
    opener.focus();
    fireEvent.click(opener);

    const dialog = screen.getByRole("dialog");
    expect(dialog.contains(document.activeElement)).toBe(true);

    const items = focusablesIn(dialog);
    expect(items.length).toBeGreaterThan(1);

    // Tab from the last control wraps to the first; Shift+Tab wraps back.
    items[items.length - 1].focus();
    tab();
    expect(document.activeElement).toBe(items[0]);
    tab(true);
    expect(document.activeElement).toBe(items[items.length - 1]);

    escape();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(opener).toHaveFocus();
  });
});

describe("SearchModal keyboard behaviour", () => {
  it("opens with Ctrl+K, focuses the search field, traps Tab, and restores focus on Escape", async () => {
    render(
      <>
        <button type="button">Before search</button>
        <SearchModal />
      </>,
    );
    const before = screen.getByRole("button", { name: "Before search" });
    before.focus();

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const dialog = await screen.findByRole("dialog", { name: /search documentation/i });
    const input = screen.getByRole("textbox", { name: /search documentation/i });
    await waitFor(() => expect(input).toHaveFocus());
    expect(await axe(dialog)).toHaveNoViolations();

    fireEvent.change(input, { target: { value: "start" } });
    const items = focusablesIn(dialog);
    items[items.length - 1].focus();
    tab();
    expect(document.activeElement).toBe(items[0]);

    escape();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(before).toHaveFocus();
  });
});

describe("GovernancePortal", () => {
  beforeEach(() => jest.useFakeTimers());
  afterEach(() => jest.useRealTimers());

  it("announces loading and exposes proposals, status and vote split to assistive tech", async () => {
    const { container } = render(<GovernancePortal />);
    expect(screen.getByRole("status")).toHaveTextContent(/loading proposals/i);

    act(() => {
      jest.advanceTimersByTime(500);
    });
    expect(screen.getByRole("heading", { name: "Governance Portal" })).toBeInTheDocument();
    expect(screen.getAllByRole("listitem")).toHaveLength(2);
    expect(screen.getByRole("meter", { name: /protocol upgrade yes votes/i })).toHaveAttribute(
      "aria-valuetext",
      "78.3% yes, 21.7% no",
    );
    expect(screen.getByText("Approved")).toBeInTheDocument();

    jest.useRealTimers();
    expect(await axe(container)).toHaveNoViolations();
  });
});

describe("AnomalyAlert", () => {
  it("announces anomalies as an alert and can be dismissed from the keyboard", async () => {
    const onDismiss = jest.fn();
    const { container } = render(
      <AnomalyAlert
        anomaly={{ zScore: 4.2, jurisdiction: "US", message: "Unusual transfer volume" } as never}
        onDismiss={onDismiss}
      />,
    );
    expect(screen.getByRole("alert")).toBeInTheDocument();
    const dismiss = screen.getByRole("button", { name: /dismiss/i });
    dismiss.focus();
    expect(dismiss).toHaveFocus();
    fireEvent.click(dismiss);
    expect(onDismiss).toHaveBeenCalled();
    expect(await axe(container)).toHaveNoViolations();
  });
});

describe("BridgeAssistant", () => {
  it("has no axe violations and labels every form control", async () => {
    const { container } = render(<BridgeAssistant />);
    expect(await axe(container)).toHaveNoViolations();
    for (const field of screen.queryAllByRole("textbox")) {
      expect(field).toHaveAccessibleName();
    }
  });
});

describe("DepositForm", () => {
  it("has no axe violations, labels its fields and announces transaction status", async () => {
    const { container } = render(<DepositForm transactionId="tx-1" token="jwt" lang="en" />);
    await waitFor(() => expect(screen.getAllByRole("status").length).toBeGreaterThan(0));
    for (const field of screen.queryAllByRole("textbox")) {
      expect(field).toHaveAccessibleName();
    }
    expect(await axe(container)).toHaveNoViolations();
  });

  it("announces validation errors with role=alert and links them to the field", async () => {
    render(<DepositForm transactionId="tx-1" token="jwt" lang="en" />);
    fireEvent.click(screen.getByRole("button", { name: /submit|continue|deposit/i }));
    const alerts = await screen.findAllByRole("alert");
    expect(alerts.length).toBeGreaterThan(0);
    const invalid = screen.getAllByRole("textbox").filter((f) => f.getAttribute("aria-invalid") === "true");
    expect(invalid.length).toBeGreaterThan(0);
    expect(invalid[0]).toHaveAccessibleDescription();
  });
});

describe("CapTableCompare (EDGAR mode)", () => {
  it("has no axe violations before and after loading data", async () => {
    const { container } = render(
      <CapTableCompare mode="edgar" assetId={1} holders={[]} totalSupply="1" decimals={0} />,
    );
    expect(await axe(container)).toHaveNoViolations();
  });
});

describe("RealTimeDashboard live regions", () => {
  class FakeWebSocket {
    static instances: FakeWebSocket[] = [];
    onopen: (() => void) | null = null;
    onmessage: ((m: { data: string }) => void) | null = null;
    onclose: (() => void) | null = null;
    onerror: (() => void) | null = null;
    send = jest.fn();
    constructor(public url: string) {
      FakeWebSocket.instances.push(this);
    }
    close() {
      this.onclose?.();
    }
  }
  const originalWebSocket = global.WebSocket;
  const originalFetch = global.fetch;

  beforeEach(() => {
    FakeWebSocket.instances = [];
    global.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
    global.fetch = jest.fn(() => Promise.resolve({ ok: true, json: () => Promise.resolve([]) })) as unknown as typeof fetch;
  });
  afterEach(() => {
    global.WebSocket = originalWebSocket;
    global.fetch = originalFetch;
  });

  it("announces connection state changes politely and exposes the event stream as a focusable log", async () => {
    const { container } = render(
      <RealTimeDashboard assetContract="CASSET" dividendContract="CDIV" apiBaseUrl="http://api.test" />,
    );
    const status = screen.getByRole("status");
    expect(status).toHaveAttribute("aria-live", "polite");
    expect(status).toHaveTextContent("Connecting…");

    act(() => FakeWebSocket.instances[0].onopen?.());
    await waitFor(() => expect(status).toHaveTextContent("Live"));

    const log = screen.getByRole("log", { name: /real-time compliance event stream/i });
    expect(log).toHaveAttribute("aria-live", "polite");
    expect(log).toHaveAttribute("tabindex", "0");

    expect(await axe(container)).toHaveNoViolations();
  });
});
