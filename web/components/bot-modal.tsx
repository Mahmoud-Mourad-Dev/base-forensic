"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { Bot as BotIcon, Copy, ExternalLink, X } from "lucide-react";
import type { Bot } from "@/lib/types";
import { formatWei, shortHash } from "@/lib/utils";

export function BotModal({ bot, onClose }: { bot: Bot | null; onClose: () => void }) {
  const executor = bot?.executor;
  return <Dialog.Root open={!!bot} onOpenChange={(value)=>!value&&onClose()}><Dialog.Portal><Dialog.Overlay className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm"/><Dialog.Content className="panel fixed left-1/2 top-1/2 z-50 w-[calc(100%-2rem)] max-w-xl -translate-x-1/2 -translate-y-1/2 rounded-2xl p-6">
    {bot&&<><div className="flex items-start justify-between"><div className="flex gap-3"><div className="rounded-xl bg-violet-500/10 p-3"><BotIcon className="size-6 text-violet-300"/></div><div><Dialog.Title className="text-lg font-semibold">Executor evidence profile</Dialog.Title><div className="mt-1 flex items-center gap-2 font-mono text-xs text-slate-400">{executor?shortHash(executor,12,8):"Unknown executor"}{executor&&<Copy onClick={()=>navigator.clipboard.writeText(executor)} className="size-3.5 cursor-pointer hover:text-white"/>}</div></div></div><Dialog.Close><X className="size-5 text-slate-500"/></Dialog.Close></div>
    <div className="my-6 grid grid-cols-2 gap-3 sm:grid-cols-4">{[["Verified",bot.verified_transaction_count],["Inferred",bot.inferred_transaction_count],["Ambiguous",bot.ambiguous_transaction_count],["Profitable",bot.profitable_transaction_count]].map(([key,value])=><div key={key} className="rounded-xl border border-slate-800 bg-black/20 p-3"><div className="text-[10px] uppercase tracking-wider text-slate-600">{key}</div><div className="mt-1 text-sm font-semibold">{value}</div></div>)}</div>
    <div className="space-y-3 rounded-xl border border-slate-800 p-4 text-sm"><div className="flex justify-between"><span className="text-slate-500">Verified total profit</span><span className="font-mono text-emerald-300">{bot.verified_total_profit_raw?formatWei(bot.verified_total_profit_raw):"unknown"}</span></div><div className="flex justify-between"><span className="text-slate-500">Median verified profit</span><span className="font-mono">{bot.median_profit_raw?formatWei(bot.median_profit_raw):"unknown"}</span></div><div className="flex justify-between"><span className="text-slate-500">Activity window</span><span>#{bot.first_seen.toLocaleString()} — #{bot.last_seen.toLocaleString()}</span></div><div className="flex justify-between"><span className="text-slate-500">Funding evidence</span><span>{bot.funding_methods.join(", ")||"unknown"}</span></div></div>
    {executor&&<a href={`https://basescan.org/address/${executor}`} target="_blank" className="mt-5 flex items-center justify-center gap-2 rounded-lg border border-slate-700 py-2.5 text-sm text-slate-300 hover:border-emerald-400/40 hover:text-emerald-300">Open on BaseScan <ExternalLink className="size-4"/></a>}</>}
  </Dialog.Content></Dialog.Portal></Dialog.Root>;
}
