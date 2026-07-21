"use client";
import * as Dialog from "@radix-ui/react-dialog";
import { Bot as BotIcon, Copy, ExternalLink, X } from "lucide-react";
import type { Bot } from "@/lib/types";
import { shortHash, formatWei } from "@/lib/utils";

export function BotModal({ bot, onClose }: { bot: Bot | null; onClose: () => void }) {
  return <Dialog.Root open={!!bot} onOpenChange={(v)=>!v&&onClose()}><Dialog.Portal><Dialog.Overlay className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm"/><Dialog.Content className="panel fixed left-1/2 top-1/2 z-50 w-[calc(100%-2rem)] max-w-xl -translate-x-1/2 -translate-y-1/2 rounded-2xl p-6">
    {bot&&<><div className="flex items-start justify-between"><div className="flex gap-3"><div className="rounded-xl bg-violet-500/10 p-3"><BotIcon className="size-6 text-violet-300"/></div><div><Dialog.Title className="text-lg font-semibold">Bot intelligence profile</Dialog.Title><div className="mt-1 flex items-center gap-2 font-mono text-xs text-slate-400">{shortHash(bot.address,12,8)}<Copy onClick={()=>navigator.clipboard.writeText(bot.address)} className="size-3.5 cursor-pointer hover:text-white"/></div></div></div><Dialog.Close><X className="size-5 text-slate-500"/></Dialog.Close></div>
    <div className="my-6 grid grid-cols-2 gap-3 sm:grid-cols-4">{[["Classification",bot.classification],["Transactions",bot.total_tx_count.toLocaleString()],["Success rate",`${bot.success_rate.toFixed(1)}%`],["Entity",bot.contract_type]].map(([k,v])=><div key={k} className="rounded-xl border border-slate-800 bg-black/20 p-3"><div className="text-[10px] uppercase tracking-wider text-slate-600">{k}</div><div className="mt-1 text-sm font-semibold">{v}</div></div>)}</div>
    <div className="space-y-3 rounded-xl border border-slate-800 p-4 text-sm"><div className="flex justify-between"><span className="text-slate-500">Estimated profit</span><span className="font-mono text-emerald-300">{formatWei(bot.estimated_profit_wei)}</span></div><div className="flex justify-between"><span className="text-slate-500">Total gas spent</span><span className="font-mono">{formatWei(bot.total_gas_wei)}</span></div><div className="flex justify-between"><span className="text-slate-500">Activity window</span><span>#{bot.first_seen.toLocaleString()} — #{bot.last_seen.toLocaleString()}</span></div></div>
    <a href={`https://basescan.org/address/${bot.address}`} target="_blank" className="mt-5 flex items-center justify-center gap-2 rounded-lg border border-slate-700 py-2.5 text-sm text-slate-300 hover:border-emerald-400/40 hover:text-emerald-300">Open on BaseScan <ExternalLink className="size-4"/></a></>}
  </Dialog.Content></Dialog.Portal></Dialog.Root>;
}
