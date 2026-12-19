/**
 * Keyboard and screen-reader checks for interactive components (#93).
 *
 * axe (WCAG 2.1 AA) on every component, plus the behaviour axe cannot see:
 * focus moves into modals and stays there, Escape dismisses them, focus is
 * restored to the opener, and asynchronous / real-time updates are announced
 * through live regions.
 */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { axe } from "jest-axe";
import { useState } from "react";

import { AccountRecoveryModal } from "../../components/AccountRecoveryModal";
import { BridgeAssistant } from "../../components/BridgeAssistant";
import { CapTableEdgarCompare } from "../../components/CapTableEdgarCompare";
import { GovernancePortal } from "../../components/GovernancePortal";
import { DepositForm } from "../../components/sep24/DepositForm";

jest.mock("next/navigation", () => ({
  useRouter: () => ({ push: jest.fn() }),
  usePathname: () => "/docs/getting-started",
  useSearchParams: () => new URLSearchParams(),
}));

jest.mock("@/lib/sep24", () => {
  class Sep24ApiError extends Error {}
  return {
    Sep24ApiError,
    sep24: {
      getTransaction: jest.fn().mockResolvedValue({ id: "tx-1", status: "incomplete" }),
      submitKyc: jest.fn(),
      confirmExternal: jest.fn(),
    },
  };
});

const WCAG = { runOnly: { type: "tag" as const, values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] } };

function RecoveryHarness() {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <button type="button" onClick={() => setOpen(true)}>
        Recover account
      </button>
      <AccountRecoveryModal isOpen={open} onClose={() => setOpen(false)} />
    </div>
  );
}

describe("AccountRecoveryModal keyboard and screen-reader behaviour", () => {
  it("passes axe while open", async () => {
    const { container } = render(<AccountRecoveryModal isOpen onClose={() => {}} />);
    expect(await axe(container, WCAG)).toHaveNoViolations();
  });

  it("moves focus into the dialog and restores it to the opener on Escape", () => {
    render(<RecoveryHarness />);
    const opener = screen.getByRole("button", { name: "Recover account" });
    opener.focus();
    fireEvent.click(opener);

    const dialog = screen.getByRole("dialog", { name: /social recovery/i });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(dialog.contains(document.activeElement)).toBe(true);

    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(opener);
  });

  it("keeps Tab and Shift+Tab inside the dialog", () => {
    render(<AccountRecoveryModal isOpen onClose={() => {}} />);
    const dialog = screen.getByRole("dialog");
    const close = screen.getByRole("button", { name: "Close dialog" });
    const cancel = screen.getByRole("button", { name: "Cancel" });

    // The submit button is disabled until an address is typed, so Cancel is last.
    cancel.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(document.activeElement).toBe(close);

    fireEvent.keyDown(document, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(cancel);
    expect(dialog.contains(document.activeElement)).toBe(true);
  });

  it("announces lookup errors with role=alert", async () => {
    const fetchMock = jest.fn().mockResolvedValue({ ok: false, status: 404, json: async () => ({}) });
    const realFetch = global.fetch;
    global.fetch = fetchMock as unknown as typeof fetch;
    try {
      render(<AccountRecoveryModal isOpen onClose={() => {}} />);
      fireEvent.change(screen.getByLabelText(/stellar account address/i), { target: { value: "GABC" } });
      fireEvent.click(screen.getByRole("button", { name: /verify identities/i }));
      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent(/not registered/i);
    } finally {
      global.fetch = realFetch;
    }
  });
});

describe("GovernancePortal", () => {
  beforeEach(() => jest.useFakeTimers());
  afterEach(() => jest.useRealTimers());

  it("announces loading completion through a status region and passes axe", async () => {
    const { container } = render(<GovernancePortal />);
    const status = screen.getByRole("status");
    expect(status).toHaveTextContent(/loading proposals/i);
    expect(screen.getByRole("region", { name: "Governance Portal" })).toHaveAttribute("aria-busy", "true");

    act(() => {
      jest.advanceTimersByTime(600);
    });
    expect(status).toHaveTextContent("2 proposals loaded.");
    expect(screen.getAllByRole("meter")).toHaveLength(2);
    expect(screen.getByRole("meter", { name: "Protocol Upgrade yes votes" })).toHaveAttribute(
      "aria-valuetext",
      "78.3% yes, 21.7% no (60 votes)"
    );

    jest.useRealTimers();
    expect(await axe(container, WCAG)).toHaveNoViolations();
  });
});

describe("BridgeAssistant", () => {
  it("passes axe, names every control and keeps a visible focus style on inputs", async () => {
    const { container } = render(<BridgeAssistant />);
    expect(await axe(container, WCAG)).toHaveNoViolations();

    expect(screen.getByRole("button", { name: "Start bridge transfer" })).toBeDisabled();
    for (const name of ["Amount to bridge", "Destination EVM address"]) {
      const input = screen.getByLabelText(name);
      expect(input).toHaveAttribute("aria-invalid", "false");
      expect(input.className).toMatch(/focus-visible:ring-2/);
    }
  });
});

describe("CapTableEdgarCompare", () => {
  it("passes axe with on-chain and filing data", async () => {
    const { container } = render(
      <CapTableEdgarCompare
        assetId="1"
        totalSupply="1000000"
        decimals={0}
        holders={[
          { address: "GAAA", balance: "600000" },
          { address: "GBBB", balance: "400000" },
        ]}
        filing={[
          { address: "GAAA", ownerCik: "0000001", ownerName: "Alpha Holdings", shares: 550000 },
          { address: "GCCC", ownerCik: "0000002", ownerName: "Gamma LLC", shares: 100000 },
        ]}
      />
    );
    expect(await axe(container, WCAG)).toHaveNoViolations();
    for (const input of Array.from(container.querySelectorAll("input, select, textarea"))) {
      expect(input).toHaveAccessibleName();
    }
  });
});

describe("DepositForm", () => {
  it("passes axe, labels every field and exposes a polite status region", async () => {
    const { container } = render(<DepositForm transactionId="tx-1" token="token" lang="en" />);
    await waitFor(() => expect(container.querySelector("form")).toBeInTheDocument());
    expect(await axe(container, WCAG)).toHaveNoViolations();
    for (const input of Array.from(container.querySelectorAll("input, select, textarea"))) {
      expect(input).toHaveAccessibleName();
    }
    expect(container.querySelector('[aria-live="polite"]')).toBeInTheDocument();
  });
});
