import { fetchWithDeprecationWarning } from "./deprecation";

export * from "./mmr";
export * from "./contracts";
export * as contractWrappers from "./generated/contracts";

export class TesseraClient {
    constructor(private baseUrl: string) {}

    async getAssets() {
        const res = await fetchWithDeprecationWarning(`${this.baseUrl}/v1/assets`);
        return res.json();
    }

    /** Current MMR root and leaf count (issue #318). */
    async getMmrRoot(): Promise<{ leaf_count: number; root: string; latest_ledger_sequence: number | null }> {
        const res = await fetchWithDeprecationWarning(`${this.baseUrl}/v1/proofs/mmr`);
        return res.json();
    }

    /** Checkpoint proof for `ledgerSeq`; verify it with `verifyCheckpointProof`. */
    async getMmrProof(ledgerSeq: number, account?: string): Promise<import("./mmr").MmrProofResponse> {
        const query = account ? `?account=${encodeURIComponent(account)}` : "";
        const res = await fetchWithDeprecationWarning(`${this.baseUrl}/v1/proofs/mmr/${ledgerSeq}${query}`);
        if (!res.ok) throw new Error(`proof request failed: ${res.status}`);
        return res.json();
    }

    async simulateAndExplain(tx: unknown): Promise<unknown> {
        const res = await fetch(`${this.baseUrl}/v1/simulate`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ transaction: tx }),
        });
        if (!res.ok) throw new Error(`simulation failed: ${res.status}`);
        return res.json();
    }
}
