import type { BlockReport, Bot } from "./types";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, { ...init, headers: { "Content-Type": "application/json", ...init?.headers } });
  if (!response.ok) throw new Error((await response.json().catch(() => null))?.error ?? `HTTP ${response.status}`);
  return response.json();
}
export const api = {
  rpc: () => request<{ url: string }>("/api/config/rpc"),
  saveRpc: (url: string) => request<{ url: string }>("/api/config/rpc", { method: "PUT", body: JSON.stringify({ url }) }),
  providers: () => request<{ id: string; name: string; configured: boolean; active: boolean }[]>("/api/config/rpc/providers"),
  selectRpc: (provider: string) => request<{ url: string }>("/api/config/rpc/select", { method: "POST", body: JSON.stringify({ provider }) }),
  testRpc: (url?: string) => request<{ connected: boolean; latency_ms: number; chain_id: number; latest_block: number }>("/api/config/rpc/test", { method: "POST", ...(url ? { body: JSON.stringify({ url }) } : {}) }),
  reports: () => request<BlockReport[]>("/api/reports"),
  bots: () => request<Bot[]>("/api/bots"),
  analyze: (from_block: number, to_block?: number) => request<BlockReport>("/api/analyze", { method: "POST", body: JSON.stringify({ from_block, to_block }) }),
  stream: (start: boolean) => request<{ running: boolean }>(`/api/stream/${start ? "start" : "stop"}`, { method: "POST", body: JSON.stringify({}) }),
};
