import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) { return twMerge(clsx(inputs)); }
export function shortHash(value: string, start = 6, end = 4) { return `${value.slice(0, start)}…${value.slice(-end)}`; }
export function formatWei(value: string) {
  const n = Number(value) / 1e18;
  if (!Number.isFinite(n)) return "0 ETH";
  return `${n.toLocaleString("en-US", { maximumFractionDigits: 5 })} ETH`;
}
