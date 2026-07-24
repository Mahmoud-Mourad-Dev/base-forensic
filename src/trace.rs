use std::collections::{BTreeSet, HashMap};

use alloy_primitives::{Address, U256};
use alloy_provider::{ext::DebugApi, ext::TraceApi, Provider};
use alloy_rpc_types_trace::{
    geth::{CallConfig, CallFrame, GethDebugTracingOptions},
    parity::Action,
};

use crate::{
    fetcher::BaseProvider,
    types::{
        AnalysisMode, EvidenceStatus, FinancialValue, RouteCandidate, TraceProviderCapability,
    },
};

pub fn logs_only_capability(
    requested: AnalysisMode,
    reason: Option<String>,
) -> TraceProviderCapability {
    TraceProviderCapability {
        requested_mode: requested,
        active_mode: AnalysisMode::LogsOnly,
        debug_trace_transaction: false,
        trace_transaction: false,
        method_used: None,
        tracer_used: None,
        fallback_reason: reason,
    }
}

pub async fn detect_capabilities(
    provider: &BaseProvider,
    requested: AnalysisMode,
) -> TraceProviderCapability {
    if requested == AnalysisMode::LogsOnly {
        return logs_only_capability(requested, None);
    }
    let modules = provider
        .client()
        .request::<_, HashMap<String, String>>("rpc_modules", ())
        .await;
    match modules {
        Ok(modules) => TraceProviderCapability {
            requested_mode: requested,
            active_mode: AnalysisMode::LogsOnly,
            debug_trace_transaction: modules.contains_key("debug"),
            trace_transaction: modules.contains_key("trace"),
            method_used: None,
            tracer_used: None,
            fallback_reason: (!modules.contains_key("debug") && !modules.contains_key("trace"))
                .then(|| "rpc_modules لا يعلن debug أو trace".into()),
        },
        Err(error) => logs_only_capability(
            requested,
            Some(format!(
                "تعذر كشف RPC capabilities عبر rpc_modules: {error}"
            )),
        ),
    }
}

/// يحاول callTracer أولاً ثم Parity trace. أي فشل يعيد نتيجة logs-only صريحة ولا يرقي الأدلة.
pub async fn verify_candidate(
    provider: &BaseProvider,
    candidate: &mut RouteCandidate,
    beneficiary: Address,
) -> TraceProviderCapability {
    let options = GethDebugTracingOptions::call_tracer(CallConfig::default().with_log());
    match provider
        .debug_trace_transaction_call(candidate.tx_hash, options)
        .await
    {
        Ok(frame) => {
            apply_call_frame(candidate, &frame, beneficiary);
            let capability = TraceProviderCapability {
                requested_mode: AnalysisMode::TraceVerified,
                active_mode: AnalysisMode::TraceVerified,
                debug_trace_transaction: true,
                trace_transaction: false,
                method_used: Some("debug_traceTransaction".into()),
                tracer_used: Some("callTracer(withLog=true)".into()),
                fallback_reason: None,
            };
            candidate.trace_provider_capability = capability.clone();
            capability
        }
        Err(debug_error) => match provider.trace_transaction(candidate.tx_hash).await {
            Ok(traces) => {
                apply_parity_trace(candidate, &traces, beneficiary);
                let capability = TraceProviderCapability {
                    requested_mode: AnalysisMode::TraceVerified,
                    active_mode: AnalysisMode::TraceVerified,
                    debug_trace_transaction: false,
                    trace_transaction: true,
                    method_used: Some("trace_transaction".into()),
                    tracer_used: Some("parity call tree".into()),
                    fallback_reason: Some(format!(
                        "debug_traceTransaction غير متاح؛ استُخدم trace_transaction: {debug_error}"
                    )),
                };
                candidate.trace_provider_capability = capability.clone();
                capability
            }
            Err(trace_error) => {
                let capability = logs_only_capability(
                    AnalysisMode::TraceVerified,
                    Some(format!(
                        "debug_traceTransaction: {debug_error}; trace_transaction: {trace_error}"
                    )),
                );
                candidate.trace_provider_capability = capability.clone();
                candidate.warnings.push(
                    "فشل RPC trace؛ حُفظت النتيجة logs-only ولم تُعرض كـ trace-verified".into(),
                );
                capability
            }
        },
    }
}

fn apply_call_frame(candidate: &mut RouteCandidate, root: &CallFrame, beneficiary: Address) {
    let mut frames = Vec::new();
    collect_frames(root, "0", &mut frames);
    let pools = candidate.pool_path_set();
    let callers = swap_callers(&frames, &pools);
    let mut log_frames = HashMap::<u64, String>::new();
    let (builder_total, builder_sender, native_movements) =
        native_payment_summary(&frames, beneficiary);
    let wrap_or_unwrap = has_weth_wrap_or_unwrap(&frames);

    for (id, frame) in &frames {
        for log in &frame.logs {
            if let Some(index) = log.index {
                log_frames.insert(index, id.clone());
            }
        }
    }

    for hop in &mut candidate.hops {
        if let Some(frame_id) = log_frames.get(&hop.swap_log_index) {
            hop.trace_frame_id = Some(frame_id.clone());
        } else {
            hop.warnings.push("تعذر ربط Swap بإطار trace".into());
            if hop.evidence_status == EvidenceStatus::Verified {
                hop.evidence_status = EvidenceStatus::Ambiguous;
            }
        }
    }
    for transfer in &mut candidate.transfers {
        transfer.trace_frame_id = log_frames.get(&transfer.log_index).cloned();
    }

    if callers.len() == 1 {
        let executor = callers.iter().next().copied();
        candidate.actual_executor = executor;
        candidate.executor_evidence.actual_executor = executor;
        candidate.executor_evidence.status = EvidenceStatus::Verified;
        candidate.executor_evidence.rationale =
            "العنوان الوحيد الذي استدعى دالة swap على المسابح المرصودة في callTracer".into();
    } else if callers.len() > 1 {
        candidate.actual_executor = None;
        candidate.executor_evidence.actual_executor = None;
        candidate.executor_evidence.status = EvidenceStatus::Ambiguous;
        candidate.executor_evidence.rationale =
            "عدة عناوين استدعت المسابح؛ لا يوجد منفذ وحيد مثبت".into();
        candidate
            .anomaly_flags
            .push("trace_and_log_executor_ambiguous".into());
    }

    if !builder_total.is_zero() {
        candidate.builder_payment_recipient = Some(beneficiary);
        candidate.builder_payment = FinancialValue::verified(
            None,
            builder_total,
            "مجموع حركات ETH الأصلية إلى coinbase/beneficiary في callTracer",
        );
        if let Some(sender) = builder_sender {
            candidate.fee_recipients.push(beneficiary);
            if Some(sender) != candidate.actual_executor {
                candidate.related_bot_addresses_push(sender);
            }
        }
    } else {
        candidate.builder_payment = FinancialValue::verified(
            None,
            U256::ZERO,
            "لم يظهر تحويل ETH إلى beneficiary في trace الكامل",
        );
    }
    if native_movements > 0 {
        candidate.warnings.push(format!(
            "رصد callTracer عدد {native_movements} من حركات ETH الأصلية"
        ));
    }
    if wrap_or_unwrap {
        candidate
            .warnings
            .push("رُصد WETH deposit/withdraw في شجرة الاستدعاء".into());
    }
}

fn swap_callers(frames: &[(String, &CallFrame)], pools: &BTreeSet<Address>) -> BTreeSet<Address> {
    frames
        .iter()
        .filter_map(|(_, frame)| {
            (frame.to.is_some_and(|to| pools.contains(&to))
                && frame.input.starts_with(&[0x02, 0x2c, 0x0d, 0x9f]))
            .then_some(frame.from)
        })
        .collect()
}

fn native_payment_summary(
    frames: &[(String, &CallFrame)],
    beneficiary: Address,
) -> (U256, Option<Address>, usize) {
    let mut total = U256::ZERO;
    let mut last_sender = None;
    let mut movements = 0;
    for (_, frame) in frames {
        if let (Some(to), Some(value)) = (frame.to, frame.value) {
            if !value.is_zero() {
                movements += 1;
                if to == beneficiary {
                    total = total.saturating_add(value);
                    last_sender = Some(frame.from);
                }
            }
        }
    }
    (total, last_sender, movements)
}

fn has_weth_wrap_or_unwrap(frames: &[(String, &CallFrame)]) -> bool {
    frames.iter().any(|(_, frame)| {
        frame.input.starts_with(&[0xd0, 0xe3, 0x0d, 0xb0])
            || frame.input.starts_with(&[0x2e, 0x1a, 0x7d, 0x4d])
    })
}

fn apply_parity_trace(
    candidate: &mut RouteCandidate,
    traces: &[alloy_rpc_types_trace::parity::LocalizedTransactionTrace],
    beneficiary: Address,
) {
    let pools = candidate.pool_path_set();
    let mut callers = BTreeSet::new();
    let mut builder_total = U256::ZERO;
    for localized in traces {
        if let Action::Call(call) = &localized.trace.action {
            if pools.contains(&call.to) && call.input.starts_with(&[0x02, 0x2c, 0x0d, 0x9f]) {
                callers.insert(call.from);
            }
            if call.to == beneficiary && !call.value.is_zero() {
                builder_total = builder_total.saturating_add(call.value);
            }
        }
    }
    if callers.len() == 1 {
        let executor = callers.iter().next().copied();
        candidate.actual_executor = executor;
        candidate.executor_evidence.actual_executor = executor;
        candidate.executor_evidence.status = EvidenceStatus::Verified;
        candidate.executor_evidence.rationale =
            "العنوان الوحيد الذي استدعى swap وفق trace_transaction".into();
    } else {
        candidate.executor_evidence.status = EvidenceStatus::Ambiguous;
        candidate.executor_evidence.rationale = "تعذر تحديد منفذ وحيد من Parity trace".into();
    }
    candidate.builder_payment_recipient = (!builder_total.is_zero()).then_some(beneficiary);
    candidate.builder_payment = FinancialValue::verified(
        None,
        builder_total,
        "حركات القيمة الأصلية إلى beneficiary في trace_transaction",
    );
    candidate
        .warnings
        .push("Parity trace لا يربط logIndex بإطار؛ بقي ربط السجلات غير متاح".into());
}

fn collect_frames<'a>(frame: &'a CallFrame, id: &str, output: &mut Vec<(String, &'a CallFrame)>) {
    output.push((id.into(), frame));
    for (index, child) in frame.calls.iter().enumerate() {
        collect_frames(child, &format!("{id}.{index}"), output);
    }
}

trait CandidateTraceExt {
    fn pool_path_set(&self) -> BTreeSet<Address>;
    fn related_bot_addresses_push(&mut self, address: Address);
}

impl CandidateTraceExt for RouteCandidate {
    fn pool_path_set(&self) -> BTreeSet<Address> {
        self.hops.iter().map(|hop| hop.pool_address).collect()
    }

    fn related_bot_addresses_push(&mut self, address: Address) {
        // RouteCandidate لا يصدّر القائمة مباشرة؛ نحفظ العلاقة كتحذير قابل للتدقيق
        // ثم ينقل calculator العناوين الصريحة التي يملكها.
        self.warnings
            .push(format!("عنوان مرتبط ظهر في trace: {address:#x}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_capability_never_claims_trace_verified() {
        let capability =
            logs_only_capability(AnalysisMode::TraceVerified, Some("method not found".into()));
        assert_eq!(capability.active_mode, AnalysisMode::LogsOnly);
        assert!(!capability.debug_trace_transaction);
        assert!(capability.fallback_reason.is_some());
    }

    #[test]
    fn frame_ids_are_stable_depth_first_paths() {
        let root = CallFrame {
            calls: vec![
                CallFrame::default(),
                CallFrame {
                    calls: vec![CallFrame::default()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut frames = Vec::new();
        collect_frames(&root, "0", &mut frames);
        assert_eq!(
            frames.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            vec!["0", "0.0", "0.1", "0.1.0"]
        );
    }

    #[test]
    fn executor_is_swap_caller_not_top_level_router() {
        let initiator = Address::with_last_byte(1);
        let router = Address::with_last_byte(2);
        let executor = Address::with_last_byte(3);
        let pool = Address::with_last_byte(4);
        let root = CallFrame {
            from: initiator,
            to: Some(router),
            calls: vec![CallFrame {
                from: router,
                to: Some(executor),
                calls: vec![CallFrame {
                    from: executor,
                    to: Some(pool),
                    input: vec![0x02, 0x2c, 0x0d, 0x9f].into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut frames = Vec::new();
        collect_frames(&root, "0", &mut frames);
        let callers = swap_callers(&frames, &BTreeSet::from([pool]));
        assert_eq!(callers, BTreeSet::from([executor]));
        assert!(!callers.contains(&router));
    }

    #[test]
    fn weth_wrap_and_unwrap_selectors_are_visible_in_trace_frames() {
        for selector in [vec![0xd0, 0xe3, 0x0d, 0xb0], vec![0x2e, 0x1a, 0x7d, 0x4d]] {
            let root = CallFrame {
                input: selector.into(),
                ..Default::default()
            };
            let mut frames = Vec::new();
            collect_frames(&root, "0", &mut frames);
            assert!(has_weth_wrap_or_unwrap(&frames));
        }
    }

    #[test]
    fn builder_payment_sums_only_native_value_to_beneficiary() {
        let beneficiary = Address::with_last_byte(9);
        let payer = Address::with_last_byte(8);
        let root = CallFrame {
            calls: vec![
                CallFrame {
                    from: payer,
                    to: Some(beneficiary),
                    value: Some(U256::from(7)),
                    ..Default::default()
                },
                CallFrame {
                    from: payer,
                    to: Some(Address::with_last_byte(6)),
                    value: Some(U256::from(100)),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut frames = Vec::new();
        collect_frames(&root, "0", &mut frames);
        assert_eq!(
            native_payment_summary(&frames, beneficiary),
            (U256::from(7), Some(payer), 2)
        );
    }
}
