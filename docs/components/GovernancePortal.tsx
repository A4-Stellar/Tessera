"use client";

import { useEffect, useId, useState } from "react";

interface Proposal {
  id: string;
  title: string;
  description: string;
  proposer: string;
  status: "pending" | "voting" | "approved" | "rejected";
  yesVotes: number;
  noVotes: number;
  totalVotes: number;
  yesPercentage: number;
  noPercentage: number;
}

const mockProposals: Proposal[] = [
  { id: "p1", title: "Protocol Upgrade", description: "Upgrade the protocol", proposer: "Admin", status: "voting", yesVotes: 47, noVotes: 13, totalVotes: 60, yesPercentage: 78.3, noPercentage: 21.7 },
  { id: "p2", title: "Fee Review", description: "Review fees", proposer: "Finance", status: "approved", yesVotes: 55, noVotes: 5, totalVotes: 60, yesPercentage: 91.7, noPercentage: 8.3 },
];

const STATUS_STYLES: Record<Proposal["status"], string> = {
  pending: "border-white/20 text-base-200",
  voting: "border-amber-400/40 text-amber-200",
  approved: "border-emerald-400/40 text-emerald-200",
  rejected: "border-red-400/40 text-red-200",
};

/** Status shown as text (not colour alone). */
function ProposalStatus({ status }: { status: Proposal["status"] }) {
  return (
    <span className={`inline-flex rounded-full border px-2 py-0.5 text-xs font-medium capitalize ${STATUS_STYLES[status]}`}>
      <span className="sr-only">Status: </span>
      {status}
    </span>
  );
}

/** Governance proposals with their current vote split. */
export function GovernancePortal() {
  const [proposals] = useState<Proposal[]>(mockProposals);
  const [loading, setLoading] = useState(true);
  const headingId = useId();

  useEffect(() => {
    const id = setTimeout(() => setLoading(false), 500);
    return () => clearTimeout(id);
  }, []);

  return (
    <section aria-labelledby={headingId} aria-busy={loading} className="my-8 space-y-4">
      <h2 id={headingId} className="text-xl font-semibold text-base-50">
        Governance Portal
      </h2>
      {/* Announced when loading finishes, without moving focus. */}
      <p role="status" className="text-sm text-base-300">
        {loading ? "Loading proposals…" : `${proposals.length} proposals loaded.`}
      </p>
      {!loading && (
        <ul className="space-y-3">
          {proposals.map((p) => (
            <li key={p.id} className="rounded-xl border border-white/10 bg-base-900/60 p-4">
              <article aria-labelledby={`${headingId}-${p.id}`}>
                <div className="flex items-center justify-between gap-3">
                  <h3 id={`${headingId}-${p.id}`} className="font-semibold text-base-100">
                    {p.title}
                  </h3>
                  <ProposalStatus status={p.status} />
                </div>
                <p className="mt-1 text-sm text-base-300">{p.description}</p>
                <p className="mt-1 text-xs text-base-300">Proposed by {p.proposer}</p>
                <div
                  role="meter"
                  aria-label={`${p.title} yes votes`}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={p.yesPercentage}
                  aria-valuetext={`${p.yesPercentage.toFixed(1)}% yes, ${p.noPercentage.toFixed(1)}% no (${p.totalVotes} votes)`}
                  className="mt-3 h-2 w-full overflow-hidden rounded bg-white/10"
                >
                  <div className="h-full bg-emerald-400" style={{ width: `${p.yesPercentage}%` }} />
                </div>
                <p className="mt-1 text-xs text-base-200">
                  {p.yesPercentage.toFixed(1)}% yes | {p.noPercentage.toFixed(1)}% no
                </p>
              </article>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
