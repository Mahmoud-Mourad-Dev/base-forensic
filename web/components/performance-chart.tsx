"use client";

import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { BlockReport, Bot } from "@/lib/types";
import { shortHash } from "@/lib/utils";

const tooltipStyle = { background: "#0b1017", border: "1px solid #263040", borderRadius: 8, fontSize: 12 };

export function PerformanceChart({reports}:{reports:BlockReport[]}) {
  const data = reports.slice(-24).map((report) => ({
    time: `#${report.to_block}`,
    verified: report.transactions.filter((tx) => tx.evidence_status === "verified").length,
    inferred: report.transactions.filter((tx) => tx.evidence_status === "inferred").length,
    ambiguous: report.transactions.filter((tx) => tx.evidence_status === "ambiguous" || tx.evidence_status === "unsupported").length,
  }));
  return <ResponsiveContainer width="100%" height={235}><AreaChart data={data} margin={{left:-22,right:8,top:12}}><defs><linearGradient id="verified" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#2ee6a1" stopOpacity={.35}/><stop offset="1" stopColor="#2ee6a1" stopOpacity={0}/></linearGradient></defs><CartesianGrid stroke="#1b2330" strokeDasharray="3 3" vertical={false}/><XAxis dataKey="time" tick={{fill:"#657184",fontSize:11}} axisLine={false} tickLine={false}/><YAxis allowDecimals={false} tick={{fill:"#657184",fontSize:11}} axisLine={false} tickLine={false}/><Tooltip contentStyle={tooltipStyle}/><Area type="monotone" dataKey="verified" stroke="#2ee6a1" strokeWidth={2} fill="url(#verified)"/><Area type="monotone" dataKey="inferred" stroke="#7c8cff" strokeWidth={1.5} fill="transparent"/><Area type="monotone" dataKey="ambiguous" stroke="#f59e0b" strokeWidth={1.5} fill="transparent"/></AreaChart></ResponsiveContainer>;
}

export function LeaderChart({bots}:{bots:Bot[]}) {
  const data = bots.slice(0,5).map((bot) => ({ name: shortHash(bot.executor ?? "unknown"), verified: bot.verified_transaction_count }));
  return <ResponsiveContainer width="100%" height={230}><BarChart data={data} layout="vertical" margin={{left:0,right:15}}><CartesianGrid stroke="#1b2330" horizontal={false}/><XAxis type="number" allowDecimals={false} tick={{fill:"#657184",fontSize:10}} axisLine={false} tickLine={false}/><YAxis type="category" dataKey="name" width={74} tick={{fill:"#8c98a9",fontSize:10}} axisLine={false} tickLine={false}/><Tooltip contentStyle={tooltipStyle}/><Bar dataKey="verified" fill="#7c8cff" radius={[0,5,5,0]} barSize={12}/></BarChart></ResponsiveContainer>;
}
