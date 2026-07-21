"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { Activity, CheckCircle2, Loader2, Settings2, X, Zap } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Button } from "./ui/button";
import { Input } from "./ui/input";

export function RpcModal({ open, onOpenChange }: { open: boolean; onOpenChange: (value: boolean) => void }) {
  const [url, setUrl] = useState("https://mainnet.base.org");
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<{ latency_ms: number; latest_block: number } | null>(null);
  const [error, setError] = useState("");
  const [providers, setProviders] = useState<{ id: string; name: string; configured: boolean; active: boolean }[]>([]);
  const [custom, setCustom] = useState(false);
  useEffect(() => { if (open) Promise.all([api.rpc(), api.providers()]).then(([rpc, list]) => { setUrl(rpc.url); setProviders(list); setCustom(false); }).catch(() => undefined); }, [open]);
  async function choose(provider: string) { try { const rpc = await api.selectRpc(provider); setUrl(rpc.url); setProviders(list=>list.map(item=>({...item,active:item.id===provider}))); setCustom(false); setResult(null); setError(""); } catch(e) { setError(e instanceof Error ? e.message : "Provider is not configured"); } }
  async function test() { setTesting(true); setError(""); setResult(null); try { setResult(await api.testRpc(custom ? url : undefined)); } catch (e) { setError(e instanceof Error ? e.message : "Connection failed"); } finally { setTesting(false); } }
  async function save() { try { if (custom) await api.saveRpc(url); onOpenChange(false); } catch (e) { setError(e instanceof Error ? e.message : "Could not save RPC"); } }
  return <Dialog.Root open={open} onOpenChange={onOpenChange}><Dialog.Portal><Dialog.Overlay className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm"/><Dialog.Content className="panel fixed left-1/2 top-1/2 z-50 w-[calc(100%-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-2xl p-6 shadow-2xl">
    <div className="mb-6 flex items-start justify-between"><div className="flex gap-3"><div className="rounded-xl border border-emerald-400/20 bg-emerald-400/10 p-2.5"><Settings2 className="size-5 text-emerald-300"/></div><div><Dialog.Title className="text-lg font-semibold">RPC Configuration</Dialog.Title><Dialog.Description className="mt-1 text-sm text-slate-500">Switch your Base data provider without restarting.</Dialog.Description></div></div><Dialog.Close className="rounded-lg p-1 text-slate-500 hover:bg-slate-800 hover:text-white"><X className="size-5"/></Dialog.Close></div>
    <label className="mb-2 block text-xs font-semibold uppercase tracking-[.16em] text-slate-500">Base RPC endpoint</label><Input value={url} onChange={(e)=>{setUrl(e.target.value);setCustom(true)}} placeholder="https:// or wss:// endpoint"/>
    <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">{providers.map((provider)=><button disabled={!provider.configured} key={provider.id} onClick={()=>choose(provider.id)} className={`truncate rounded-lg border px-2 py-2 text-left text-xs disabled:cursor-not-allowed disabled:opacity-35 ${provider.active?"border-emerald-400/40 bg-emerald-400/10":"border-slate-800 bg-slate-950 hover:border-slate-600"}`}><span className={provider.active?"block text-emerald-300":"block text-slate-300"}>{provider.name}</span>{provider.configured?(provider.active?"Active":"WSS ready"):"Not configured"}</button>)}</div>
    {result && <div className="mt-4 flex items-center justify-between rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-3 py-2.5 text-sm"><span className="flex items-center gap-2 text-emerald-300"><CheckCircle2 className="size-4"/>Connected · Chain 8453</span><span className="flex items-center gap-1 text-slate-400"><Zap className="size-3.5 text-amber-300"/>{result.latency_ms} ms · #{result.latest_block.toLocaleString()}</span></div>}
    {error && <div className="mt-4 rounded-lg border border-red-500/20 bg-red-500/5 px-3 py-2 text-sm text-red-300">{error}</div>}
    <div className="mt-6 flex justify-end gap-2"><Button variant="outline" disabled={testing} onClick={test}>{testing?<Loader2 className="size-4 animate-spin"/>:<Activity className="size-4"/>}Test connection</Button><Button onClick={save}>Save endpoint</Button></div>
  </Dialog.Content></Dialog.Portal></Dialog.Root>;
}
