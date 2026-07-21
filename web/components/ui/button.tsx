import * as React from "react";
import { cn } from "@/lib/utils";
export function Button({ className, variant="primary", ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary"|"outline"|"ghost" }) {
  return <button className={cn("inline-flex h-9 items-center justify-center gap-2 rounded-lg px-3.5 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-50", variant === "primary" && "bg-emerald-400 text-black hover:bg-emerald-300", variant === "outline" && "border border-slate-700 bg-slate-900/60 text-slate-200 hover:border-slate-500", variant === "ghost" && "text-slate-400 hover:bg-slate-800 hover:text-white", className)} {...props}/>;
}
