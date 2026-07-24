import type { AnalysisMode, BlockReport, Bot, ReverseEngineeringReport } from "./types";

const API_BASE = (process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:4000").replace(/\/$/, "");

export const apiUrl = (path: string) => `${API_BASE}${path}`;
export const websocketUrl = () => {
  const configured = process.env.NEXT_PUBLIC_WS_URL?.replace(/\/$/, "");
  if (configured) return `${configured}/ws/blocks`;
  return `${API_BASE.replace(/^http/, "ws")}/ws/blocks`;
};

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(apiUrl(path), { ...init, headers: { "Content-Type": "application/json", ...init?.headers } });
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
  analyze: (input: { from_block: number; to_block?: number; analysis_mode: AnalysisMode; address_filter?: string; program_filter?: string; transaction_limit?: number }) => request<BlockReport>("/api/analyze", { method: "POST", body: JSON.stringify(input) }),
  stream: (start: boolean, analysis_mode: AnalysisMode) => request<{ running: boolean }>(`/api/stream/${start ? "start" : "stop"}`, { method: "POST", body: JSON.stringify({ analysis_mode }) }),
  exportXlsx: () => apiUrl("/api/reports/export.xlsx"),
  exportJson: () => apiUrl("/api/reports/export.json"),
  exportZip: () => apiUrl("/api/reports/export.zip"),
  startReverseEngineering: (input: { executor: string; from_block: number; to_block: number; transaction_limit: number; analysis_mode: AnalysisMode }) =>
    request<{ running: boolean; executor: string }>("/api/reverse-engineering/start", { method: "POST", body: JSON.stringify(input) }),
  stopReverseEngineering: () => request<{ running: boolean }>("/api/reverse-engineering/stop", { method: "POST", body: "{}" }),
  reverseEngineeringReport: (address: string) =>
    request<ReverseEngineeringReport | { running: true }>(`/api/reverse-engineering/${address}`),
  exportReverseEngineering: (address: string) => apiUrl(`/api/reverse-engineering/${address}/export.zip`),
};
