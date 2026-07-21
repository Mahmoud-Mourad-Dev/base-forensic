import * as React from "react"; import { cn } from "@/lib/utils";
export function Badge({className,...props}:React.HTMLAttributes<HTMLSpanElement>){return <span className={cn("inline-flex items-center rounded-full border border-emerald-500/20 bg-emerald-400/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300",className)} {...props}/>}
