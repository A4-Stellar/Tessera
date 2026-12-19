import { useState, useEffect } from "react";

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
  pending: "border-base-500/40 bg-base-500/10 text-base-100",
  voting: "border-sky-400/40 bg-sky-400/10 text-sky-200",
  approved: "border-emerald-400/40 bg-emerald-400/10 text-emerald-200",
  rejected: "border-rose-400/40 bg-rose-400/10 text-rose-200",
};

const STATUS_LABELS: Record<Proposal["status"], string> = {
  pending: "Pending",
  voting: "Voting open",
  approved: "Approved",
  rejected: "Rejected",
};

/** Governance proposals with their status and vote split. */
export function GovernancePortal() {
  const [proposals] = useState<Proposal[]>(mockProposals);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const timer = setTimeout(() => setLoading(false), 500);
    return () => clearTimeout(timer);
  }, []);

  if (loading) {
    return (
      <div role="status" aria-live="polite">
        Loading proposals…
      </div>
    );
  }

  return (
    <section aria-labelledby="governance-portal-title">
      <h2 id="governance-portal-title">Governance Portal</h2>
      <ul className="space-y-3">
        {proposals.map((p) => (
          <li key={p.id} className="rounded-lg border border-white/10 p-3">
            <article aria-labelledby={`proposal-${p.id}-title`}>
              <h3 id={`proposal-${p.id}-title`}>{p.title}</h3>
              <p>{p.description}</p>
              <p className="text-sm">Proposed by {p.proposer}</p>
              <span className={`inline-block rounded-full border px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[p.status]}`}>
                <span className="sr-only">Status: </span>
                {STATUS_LABELS[p.status]}
              </span>
              <div
                role="meter"
                aria-label={`${p.title} yes votes`}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={p.yesPercentage}
                aria-valuetext={`${p.yesPercentage.toFixed(1)}% yes, ${p.noPercentage.toFixed(1)}% no`}
                className="mt-2 h-2 overflow-hidden rounded bg-rose-500/40"
              >
                <div className="h-full bg-emerald-500" style={{ width: `${p.yesPercentage}%` }} />
              </div>
              <p className="text-sm">
                {p.yesPercentage.toFixed(1)}% yes | {p.noPercentage.toFixed(1)}% no ({p.totalVotes} votes)
              </p>
            </article>
          </li>
        ))}
      </ul>
    </section>
  );
}
