"use client";

import {
  Activity,
  Bot as BotIcon,
  Download,
  ExternalLink,
  Play,
  Search,
  Settings,
  ShieldCheck,
  Square,
  X,
} from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { api } from "@/lib/api";
import { useLiveForensics } from "@/hooks/use-live-forensics";
import type {
  AnalysisMode,
  ArbitrageTx,
  Bot,
  DiscoveryClassification,
  ReverseEngineeringReport,
} from "@/lib/types";
import { REPORT_SCHEMA_VERSION } from "@/lib/types";
import { shortHash } from "@/lib/utils";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card } from "./ui/card";
import { Input } from "./ui/input";
import { RpcModal } from "./rpc-modal";

type Tab = "discovery" | "candidates" | "reverse";

const numberFormatter = new Intl.NumberFormat("en-US");
const formatNumber = (value: number) => numberFormatter.format(value);
const route = (items: string[]) =>
  items.length ? items.map((item) => shortHash(item, 6, 4)).join(" → ") : "unknown";

export function Dashboard() {
  const {
    reports,
    setReports,
    bots,
    streaming,
    setStreaming,
    liveBlock,
    refresh,
    connectionError,
    setConnectionError,
  } = useLiveForensics();
  const [tab, setTab] = useState<Tab>("discovery");
  const [rpcOpen, setRpcOpen] = useState(false);
  const [fromBlock, setFromBlock] = useState("48982560");
  const [toBlock, setToBlock] = useState("48982759");
  const [limit, setLimit] = useState("500");
  const [mode, setMode] = useState<AnalysisMode>("logs-only");
  const [query, setQuery] = useState("");
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");
  const [reverseAddress, setReverseAddress] = useState("");
  const [reverseLimit, setReverseLimit] = useState("500");
  const [reverseFrom, setReverseFrom] = useState("48982560");
  const [reverseTo, setReverseTo] = useState("48982759");
  const [reverseRunning, setReverseRunning] = useState(false);
  const [reverseReport, setReverseReport] =
    useState<ReverseEngineeringReport | null>(null);
  const reversePoll = useRef<ReturnType<typeof setTimeout> | null>(null);

  const transactions = useMemo(() => {
    const unique = new Map<string, ArbitrageTx>();
    for (const transaction of reports.flatMap((report) => report.transactions)) {
      unique.set(transaction.tx_hash, transaction);
    }
    return [...unique.values()].sort(
      (left, right) =>
        right.arbitrage_score - left.arbitrage_score ||
        left.block_number - right.block_number,
    );
  }, [reports]);

  const filteredCandidates = useMemo(
    () =>
      bots.filter((bot) =>
        (bot.executor ?? "unknown").toLowerCase().includes(query.toLowerCase()),
      ),
    [bots, query],
  );

  async function toggleStream() {
    try {
      const result = await api.stream(!streaming, mode);
      setStreaming(result.running);
    } catch (error) {
      setConnectionError(
        error instanceof Error ? error.message : "Unable to change stream state",
      );
    }
  }

  async function runDiscovery() {
    setAnalyzing(true);
    setAnalysisError("");
    try {
      const from = Number(fromBlock || liveBlock);
      const to = Number(toBlock || from);
      if (
        !Number.isSafeInteger(from) ||
        from <= 0 ||
        !Number.isSafeInteger(to) ||
        to < from
      ) {
        throw new Error("Enter a valid inclusive block range");
      }
      const report = await api.analyze({
        from_block: from,
        to_block: to,
        analysis_mode: mode,
        transaction_limit: Number(limit) || undefined,
      });
      setReports((current) => [...current, report]);
      await refresh();
    } catch (error) {
      setAnalysisError(
        error instanceof Error ? error.message : "Discovery request failed",
      );
    } finally {
      setAnalyzing(false);
    }
  }

  function analyzeBot(bot: Bot) {
    if (!bot.executor) return;
    setReverseAddress(bot.executor);
    setReverseFrom(String(bot.first_seen || Number(fromBlock)));
    setReverseTo(String(bot.last_seen || Number(toBlock)));
    setTab("reverse");
  }

  async function pollReverse(address: string) {
    try {
      const result = await api.reverseEngineeringReport(address);
      if ("running" in result) {
        reversePoll.current = setTimeout(() => pollReverse(address), 1500);
        return;
      }
      setReverseReport(result);
      setReverseRunning(false);
    } catch (error) {
      setReverseRunning(false);
      setAnalysisError(
        error instanceof Error
          ? error.message
          : "Unable to load reverse-engineering report",
      );
    }
  }

  async function startReverseEngineering() {
    setAnalysisError("");
    setReverseReport(null);
    const from = Number(reverseFrom);
    const to = Number(reverseTo);
    if (!/^0x[0-9a-fA-F]{40}$/.test(reverseAddress)) {
      setAnalysisError("Enter a valid executor address");
      return;
    }
    if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to) || to < from) {
      setAnalysisError("Enter a valid reverse-engineering block range");
      return;
    }
    try {
      setReverseRunning(true);
      await api.startReverseEngineering({
        executor: reverseAddress,
        from_block: from,
        to_block: to,
        transaction_limit: Number(reverseLimit) || 500,
        analysis_mode: mode,
      });
      await pollReverse(reverseAddress);
    } catch (error) {
      setReverseRunning(false);
      setAnalysisError(
        error instanceof Error
          ? error.message
          : "Unable to start reverse engineering",
      );
    }
  }

  async function stopReverseEngineering() {
    if (reversePoll.current) clearTimeout(reversePoll.current);
    await api.stopReverseEngineering();
    setReverseRunning(false);
  }

  return (
    <div className="grid-fade min-h-screen bg-[#07090d] text-left" dir="ltr">
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#07090d]/90 backdrop-blur-xl">
        <div className="mx-auto flex h-[70px] max-w-[1700px] items-center gap-3 px-4 sm:px-6">
          <div className="grid size-9 place-items-center rounded-xl bg-emerald-400 text-black">
            <ShieldCheck className="size-5" />
          </div>
          <div>
            <h1 className="font-semibold">Base Forensic</h1>
            <p className="text-[10px] uppercase tracking-[.18em] text-slate-600">
              Discovery before strict verification
            </p>
          </div>
          <Badge className="ml-2 hidden sm:inline-flex">
            Schema {REPORT_SCHEMA_VERSION}
          </Badge>
          <div className="ml-auto flex items-center gap-2">
            <Badge
              className={
                streaming ? "" : "border-slate-700 bg-slate-800 text-slate-400"
              }
            >
              {streaming ? "● LIVE" : "PAUSED"}
            </Badge>
            <Button variant="outline" onClick={() => setRpcOpen(true)}>
              <Settings className="size-4" />
              RPC
            </Button>
            <Button variant="outline" onClick={toggleStream}>
              {streaming ? (
                <Square className="size-4" />
              ) : (
                <Play className="size-4" />
              )}
              {streaming ? "Stop stream" : "Start stream"}
            </Button>
          </div>
        </div>
        <nav className="mx-auto flex max-w-[1700px] gap-1 px-4 sm:px-6">
          {(
            [
              ["discovery", "Discovery"],
              ["candidates", "Bot Candidates"],
              ["reverse", "Reverse Engineering"],
            ] as [Tab, string][]
          ).map(([value, label]) => (
            <button
              key={value}
              onClick={() => setTab(value)}
              className={`border-b-2 px-4 py-3 text-sm transition ${
                tab === value
                  ? "border-emerald-400 text-emerald-300"
                  : "border-transparent text-slate-500 hover:text-slate-300"
              }`}
            >
              {label}
            </button>
          ))}
        </nav>
      </header>

      <main className="mx-auto max-w-[1700px] space-y-5 p-4 sm:p-6">
        {(analysisError || connectionError) && (
          <div
            role="alert"
            className="flex items-center justify-between rounded-xl border border-red-500/20 bg-red-500/10 px-4 py-3 text-sm text-red-300"
          >
            <span>{analysisError || connectionError}</span>
            <button
              onClick={() => {
                setAnalysisError("");
                setConnectionError("");
              }}
            >
              <X className="size-4" />
            </button>
          </div>
        )}

        {tab === "discovery" && (
          <Discovery
            transactions={transactions}
            fromBlock={fromBlock}
            toBlock={toBlock}
            limit={limit}
            mode={mode}
            analyzing={analyzing}
            onFromBlock={setFromBlock}
            onToBlock={setToBlock}
            onLimit={setLimit}
            onMode={setMode}
            onRun={runDiscovery}
          />
        )}

        {tab === "candidates" && (
          <BotCandidates
            bots={filteredCandidates}
            query={query}
            onQuery={setQuery}
            onAnalyze={analyzeBot}
          />
        )}

        {tab === "reverse" && (
          <ReverseEngineering
            address={reverseAddress}
            limit={reverseLimit}
            fromBlock={reverseFrom}
            toBlock={reverseTo}
            mode={mode}
            running={reverseRunning}
            report={reverseReport}
            onAddress={setReverseAddress}
            onLimit={setReverseLimit}
            onFromBlock={setReverseFrom}
            onToBlock={setReverseTo}
            onMode={setMode}
            onStart={startReverseEngineering}
            onStop={stopReverseEngineering}
          />
        )}
      </main>
      <RpcModal open={rpcOpen} onOpenChange={setRpcOpen} />
    </div>
  );
}

function Discovery({
  transactions,
  fromBlock,
  toBlock,
  limit,
  mode,
  analyzing,
  onFromBlock,
  onToBlock,
  onLimit,
  onMode,
  onRun,
}: {
  transactions: ArbitrageTx[];
  fromBlock: string;
  toBlock: string;
  limit: string;
  mode: AnalysisMode;
  analyzing: boolean;
  onFromBlock: (value: string) => void;
  onToBlock: (value: string) => void;
  onLimit: (value: string) => void;
  onMode: (value: AnalysisMode) => void;
  onRun: () => void;
}) {
  const counts = transactions.reduce(
    (result, transaction) => {
      result[transaction.discovery_classification] += 1;
      return result;
    },
    {
      likely_arbitrage: 0,
      possible_arbitrage: 0,
      unlikely_arbitrage: 0,
      not_arbitrage: 0,
    } satisfies Record<DiscoveryClassification, number>,
  );
  return (
    <>
      <Card className="p-5">
        <div className="mb-4">
          <h2 className="font-semibold">Discovery scan</h2>
          <p className="mt-1 text-xs text-slate-500">
            Unknown DEX, factory, trace, funding, or exact profit never rejects a
            candidate by itself.
          </p>
        </div>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-5">
          <Field label="From block" value={fromBlock} onChange={onFromBlock} />
          <Field label="To block" value={toBlock} onChange={onToBlock} />
          <Field label="Transaction limit" value={limit} onChange={onLimit} />
          <ModeField value={mode} onChange={onMode} />
          <div className="flex items-end">
            <Button className="w-full" onClick={onRun} disabled={analyzing}>
              {analyzing ? (
                <Activity className="size-4 animate-spin" />
              ) : (
                <Search className="size-4" />
              )}
              {analyzing ? "Scanning…" : "Run discovery"}
            </Button>
          </div>
        </div>
      </Card>
      <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {[
          ["Candidates", transactions.length],
          ["Likely", counts.likely_arbitrage],
          ["Possible", counts.possible_arbitrage],
          ["Unlikely", counts.unlikely_arbitrage],
          ["Not arbitrage", counts.not_arbitrage],
        ].map(([label, value]) => (
          <Card key={label} className="p-4">
            <div className="text-2xl font-semibold">{formatNumber(Number(value))}</div>
            <div className="mt-1 text-[11px] text-slate-600">{label}</div>
          </Card>
        ))}
      </section>
      <Card className="overflow-hidden">
        <SectionHeader
          title="Discovered transactions"
          subtitle="Scores are explainable; strict evidence remains visible as confidence."
          action={
            <Button
              variant="outline"
              onClick={() => window.location.assign(api.exportZip())}
            >
              <Download className="size-4" />
              Export discovery ZIP
            </Button>
          }
        />
        <div className="overflow-x-auto">
          <table className="w-full min-w-[1500px] text-xs">
            <thead>
              <tr>
                {[
                  "Transaction",
                  "Block",
                  "Executor candidate",
                  "Score",
                  "Classification",
                  "Hops",
                  "Token path",
                  "Pool path",
                  "Estimated delta",
                  "Detection reasons",
                  "Evidence confidence",
                ].map((label) => (
                  <th key={label}>{label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {transactions.map((transaction) => (
                <tr key={transaction.tx_hash}>
                  <td className="font-mono">
                    <External
                      href={`https://basescan.org/tx/${transaction.tx_hash}`}
                      label={shortHash(transaction.tx_hash, 10, 6)}
                    />
                  </td>
                  <td>#{formatNumber(transaction.block_number)}</td>
                  <td className="font-mono">
                    {transaction.actual_executor
                      ? shortHash(transaction.actual_executor, 8, 6)
                      : "unknown"}
                  </td>
                  <td>
                    <Score value={transaction.arbitrage_score} />
                  </td>
                  <td>
                    <Classification value={transaction.discovery_classification} />
                  </td>
                  <td>{transaction.hop_count}</td>
                  <td className="font-mono text-[10px]">
                    {route(transaction.token_path)}
                  </td>
                  <td className="font-mono text-[10px]">
                    {route(transaction.pool_path)}
                  </td>
                  <td className="font-mono">
                    {transaction.starting_token_delta_raw ?? "unknown"}
                  </td>
                  <td className="max-w-md">
                    <details>
                      <summary className="cursor-pointer text-emerald-300">
                        {transaction.detection_reasons.length} signals
                      </summary>
                      <ul className="mt-2 space-y-1 text-[11px] text-slate-400">
                        {transaction.detection_reasons.map((reason) => (
                          <li key={reason}>{reason}</li>
                        ))}
                      </ul>
                    </details>
                  </td>
                  <td>
                    <Badge className="border-slate-700 bg-slate-800 text-slate-300">
                      {transaction.evidence_status}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}

function BotCandidates({
  bots,
  query,
  onQuery,
  onAnalyze,
}: {
  bots: Bot[];
  query: string;
  onQuery: (value: string) => void;
  onAnalyze: (bot: Bot) => void;
}) {
  return (
    <Card className="overflow-hidden">
      <SectionHeader
        title="Bot candidate leaderboard"
        subtitle="Ranked for reverse-engineering value, not estimated profit alone."
        action={
          <div className="relative">
            <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-600" />
            <Input
              className="w-72 pl-9"
              placeholder="Search executor…"
              value={query}
              onChange={(event) => onQuery(event.target.value)}
            />
          </div>
        }
      />
      <div className="overflow-x-auto">
        <table className="w-full min-w-[1300px] text-xs">
          <thead>
            <tr>
              {[
                "Address",
                "Candidates",
                "Likely",
                "Possible",
                "Average score",
                "Repeated routes",
                "Repeated selectors",
                "Priority",
                "Action",
              ].map((label) => (
                <th key={label}>{label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {bots.map((bot, index) => (
              <tr key={bot.executor ?? `unknown-${index}`}>
                <td className="font-mono">
                  {bot.executor ? (
                    <External
                      href={`https://basescan.org/address/${bot.executor}`}
                      label={shortHash(bot.executor, 10, 6)}
                    />
                  ) : (
                    "unknown"
                  )}
                </td>
                <td>{bot.candidate_transaction_count}</td>
                <td className="text-emerald-300">{bot.likely_arbitrage_count}</td>
                <td className="text-indigo-300">{bot.possible_arbitrage_count}</td>
                <td>
                  <Score value={bot.average_arbitrage_score} />
                </td>
                <td>
                  {bot.repeated_token_routes.length +
                    bot.repeated_pool_routes.length || "—"}
                </td>
                <td>
                  {bot.selector_frequencies
                    .filter((item) => item.count > 1)
                    .map((item) => `${item.value} ×${item.count}`)
                    .join(", ") || "—"}
                </td>
                <td>
                  <div className="flex items-center gap-2">
                    <Score value={bot.reverse_engineering_priority_score} />
                    <details>
                      <summary className="cursor-pointer text-slate-500">
                        why
                      </summary>
                      <ul className="absolute z-10 mt-2 max-w-sm rounded-xl border border-slate-700 bg-slate-950 p-3 text-[11px] shadow-2xl">
                        {bot.priority_reasons.map((reason) => (
                          <li key={reason} className="py-1">
                            {reason}
                          </li>
                        ))}
                      </ul>
                    </details>
                  </div>
                </td>
                <td>
                  <Button
                    disabled={!bot.executor}
                    onClick={() => onAnalyze(bot)}
                  >
                    <BotIcon className="size-4" />
                    Analyze Bot
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function ReverseEngineering({
  address,
  limit,
  fromBlock,
  toBlock,
  mode,
  running,
  report,
  onAddress,
  onLimit,
  onFromBlock,
  onToBlock,
  onMode,
  onStart,
  onStop,
}: {
  address: string;
  limit: string;
  fromBlock: string;
  toBlock: string;
  mode: AnalysisMode;
  running: boolean;
  report: ReverseEngineeringReport | null;
  onAddress: (value: string) => void;
  onLimit: (value: string) => void;
  onFromBlock: (value: string) => void;
  onToBlock: (value: string) => void;
  onMode: (value: AnalysisMode) => void;
  onStart: () => void;
  onStop: () => void;
}) {
  return (
    <>
      <Card className="p-5">
        <div className="mb-4">
          <h2 className="font-semibold">Selected bot analysis</h2>
          <p className="mt-1 text-xs text-slate-500">
            Collect top-level and discovered executor transactions, preserve
            unknown calldata, and inspect routes, funding, timing, and bytecode.
          </p>
        </div>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-6">
          <div className="xl:col-span-2">
            <Field
              label="Executor / address"
              value={address}
              onChange={onAddress}
            />
          </div>
          <Field
            label="Transaction limit"
            value={limit}
            onChange={onLimit}
          />
          <Field
            label="From block"
            value={fromBlock}
            onChange={onFromBlock}
          />
          <Field label="To block" value={toBlock} onChange={onToBlock} />
          <ModeField value={mode} onChange={onMode} />
        </div>
        <div className="mt-4 flex gap-2">
          <Button onClick={onStart} disabled={running}>
            {running ? (
              <Activity className="size-4 animate-spin" />
            ) : (
              <Play className="size-4" />
            )}
            {running ? "Analyzing…" : "Start analysis"}
          </Button>
          <Button variant="outline" onClick={onStop} disabled={!running}>
            <Square className="size-4" />
            Stop
          </Button>
          <Button
            variant="outline"
            disabled={!report}
            onClick={() =>
              report &&
              window.location.assign(api.exportReverseEngineering(report.executor))
            }
          >
            <Download className="size-4" />
            Export ZIP
          </Button>
        </div>
      </Card>
      {report && (
        <>
          <section className="grid gap-3 md:grid-cols-4">
            <Metric
              label="Likely arbitrage bot"
              value={report.conclusion.likely_arbitrage_bot ? "Yes" : "Not established"}
            />
            <Metric label="Confidence" value={report.conclusion.confidence} />
            <Metric
              label="Transactions"
              value={String(report.transactions.length)}
            />
            <Metric
              label="Runtime bytecode"
              value={`${report.bytecode_analysis.runtime_bytecode_size} bytes`}
            />
          </section>
          <div className="grid gap-5 xl:grid-cols-2">
            <ReportList
              title="Evidence supporting the conclusion"
              items={report.conclusion.supporting_evidence}
            />
            <ReportList
              title="Inferred execution logic"
              items={report.conclusion.inferred_execution_logic}
            />
            <ReportList title="What remains unknown" items={report.conclusion.unknowns} />
            <ReportList
              title="Useful observations for Base Bot"
              items={report.conclusion.useful_for_base_bot}
            />
            <ReportList
              title="Must not be copied without verification"
              items={report.conclusion.requires_further_verification}
              warning
            />
            <Card className="p-5">
              <h3 className="text-sm font-semibold">Funding and calldata</h3>
              <p className="mt-3 text-sm text-slate-400">
                {report.conclusion.funding_assessment}
              </p>
              <p className="mt-3 text-sm text-slate-400">
                {report.conclusion.calldata_assessment}
              </p>
              <div className="mt-4 flex flex-wrap gap-2">
                {report.selectors.map((selector) => (
                  <Badge key={selector.selector}>
                    {selector.selector} ×{selector.transaction_count} ·{" "}
                    {selector.encoding}
                  </Badge>
                ))}
              </div>
            </Card>
          </div>
        </>
      )}
    </>
  );
}

function Field({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <label className="text-[10px] uppercase tracking-wider text-slate-600">
      {label}
      <Input
        className="mt-1.5 font-mono"
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

function ModeField({
  value,
  onChange,
}: {
  value: AnalysisMode;
  onChange: (value: AnalysisMode) => void;
}) {
  return (
    <label className="text-[10px] uppercase tracking-wider text-slate-600">
      Analysis mode
      <select
        value={value}
        onChange={(event) => onChange(event.target.value as AnalysisMode)}
        className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#090d13] px-3 text-xs text-slate-300"
      >
        <option value="logs-only">logs-only</option>
        <option value="trace-verified">trace-enhanced</option>
      </select>
    </label>
  );
}

function SectionHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex items-center gap-4 border-b border-slate-800 p-4">
      <div>
        <h2 className="text-sm font-semibold">{title}</h2>
        <p className="mt-1 text-xs text-slate-600">{subtitle}</p>
      </div>
      {action && <div className="ml-auto">{action}</div>}
    </div>
  );
}

function Score({ value }: { value: number }) {
  const color =
    value >= 70
      ? "text-emerald-300"
      : value >= 40
        ? "text-indigo-300"
        : value >= 20
          ? "text-amber-300"
          : "text-slate-500";
  return <span className={`font-mono font-semibold ${color}`}>{value}/100</span>;
}

function Classification({ value }: { value: DiscoveryClassification }) {
  const styles: Record<DiscoveryClassification, string> = {
    likely_arbitrage: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    possible_arbitrage: "border-indigo-500/30 bg-indigo-500/10 text-indigo-300",
    unlikely_arbitrage: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    not_arbitrage: "border-slate-700 bg-slate-800 text-slate-400",
  };
  return <Badge className={styles[value]}>{value}</Badge>;
}

function External({ href, label }: { href: string; label: string }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className="inline-flex items-center gap-1 text-slate-300 hover:text-emerald-300"
    >
      {label}
      <ExternalLink className="size-3" />
    </a>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <Card className="p-4">
      <div className="text-xl font-semibold capitalize">{value}</div>
      <div className="mt-1 text-[11px] text-slate-600">{label}</div>
    </Card>
  );
}

function ReportList({
  title,
  items,
  warning = false,
}: {
  title: string;
  items: string[];
  warning?: boolean;
}) {
  return (
    <Card className={`p-5 ${warning ? "border-amber-500/20" : ""}`}>
      <h3 className="text-sm font-semibold">{title}</h3>
      <ul className="mt-3 space-y-2 text-sm text-slate-400">
        {items.map((item) => (
          <li key={item} className="flex gap-2">
            <span className={warning ? "text-amber-300" : "text-emerald-300"}>
              •
            </span>
            {item}
          </li>
        ))}
      </ul>
    </Card>
  );
}
