import type { Fork } from "./types";

export function forkCost(fork: Fork): number | null {
  const raw = fork.cost_usd ?? fork.cost;
  return typeof raw === "number" && Number.isFinite(raw) ? raw : null;
}

export function totalForkCost(forks: Fork[]): number | null {
  let seen = false;
  let total = 0;
  for (const fork of forks) {
    const cost = forkCost(fork);
    if (cost === null) continue;
    seen = true;
    total += cost;
  }
  return seen ? total : null;
}

export function fmtUsd(val: number): string {
  if (val === 0) return "$0.00";
  if (val < 0.01) return `$${val.toFixed(5)}`;
  return `$${val.toFixed(4)}`;
}
