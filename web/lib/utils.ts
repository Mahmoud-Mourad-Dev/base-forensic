import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) { return twMerge(clsx(inputs)); }
export function shortHash(value: string, start = 6, end = 4) { return `${value.slice(0, start)}…${value.slice(-end)}`; }
export function formatWei(value: string) {
  try {
    const negative = value.startsWith("-");
    const absolute = BigInt(negative ? value.slice(1) : value);
    const base = BigInt(10) ** BigInt(18);
    const whole = absolute / base;
    const fraction = (absolute % base).toString().padStart(18, "0").replace(/0+$/, "").slice(0, 8);
    return `${negative ? "-" : ""}${whole.toLocaleString("en-US")}${fraction ? `.${fraction}` : ""} ETH`;
  } catch { return "unknown"; }
}
