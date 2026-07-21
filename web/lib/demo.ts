import type { Bot, BlockReport } from "./types";

const bots = [
  ["0x6f2a4d83c59e1b217f6c3a84be902c71dce20ab4", "Arbitrage", 1842, "18.483", 97.8],
  ["0x9e71b8f424a0e943eb5f7691370c112ad63f34e1", "Sandwich", 1391, "14.206", 94.1],
  ["0x31fc8d7a91b065e1a27eec3a61c29dbd1214e830", "Flash Loan", 978, "9.847", 91.4],
  ["0xb47c2f7ad01261ca45d0f159b9c889bb49bc60ea", "Liquidator", 764, "6.202", 89.7],
  ["0xd821e57978a41a82982a5fa2b763b67943fe21a2", "MEV", 612, "4.935", 87.2],
] as const;
export const demoBots: Bot[] = bots.map((b, i) => ({ address: b[0], classification: b[1], first_seen: 28401920 - i * 1432, last_seen: 28492104 - i * 12, total_tx_count: b[2], contract_type: i === 4 ? "EOA" : "Contract", total_gas_wei: String((4.3 - i * .46) * 1e18), estimated_profit_wei: String(Number(b[3]) * 1e18), success_rate: b[4], transactions: [`0x${"a".repeat(63)}${i}`] }));
// ثابت عمدًا: يجب أن ينتج SSR وأول render في المتصفح HTML متطابقًا.
const DEMO_EPOCH = 1_768_867_200;
export const demoReports: BlockReport[] = Array.from({ length: 8 }, (_, i) => ({ from_block: 28492092 + i, to_block: 28492092 + i, total_blocks_analyzed: 1, total_transactions_scanned: 142 + i * 11, generated_at_unix: DEMO_EPOCH - (7-i)*120, transactions: i % 2 ? [] : [{ tx_hash: `0x${String(i+1).repeat(64)}`, bot_contract: demoBots[i % demoBots.length].address, block_number: 28492092+i, path: { tokens: ["WETH", "USDC", "AERO", "WETH"], pairs: ["p1","p2","p3"] }, gross_profit_wei: String((.12+i*.02)*1e18), l2_execution_fee_wei: String(.0021e18), l1_data_fee_wei: String(.0002e18), total_gas_cost_wei: String(.0023e18), net_profit_wei: String((.1177+i*.02)*1e18), profitable: true }] }));
export const performanceData = [
  { time: "08:00", profit: 1.8, gas: .42 }, { time: "10:00", profit: 2.9, gas: .55 }, { time: "12:00", profit: 2.4, gas: .48 }, { time: "14:00", profit: 4.2, gas: .72 }, { time: "16:00", profit: 3.7, gas: .61 }, { time: "18:00", profit: 5.1, gas: .83 }, { time: "20:00", profit: 4.6, gas: .7 },
];
