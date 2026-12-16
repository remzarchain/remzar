//! utility/audit_report_003_json.rs

use serde::Serialize;
use serde_json::ser::{PrettyFormatter, Serializer};
use std::{fs, io, path::Path};

use crate::utility::{
    alpha_001_global_configuration::GlobalConfiguration,
    audit_report_001_hub::{
        AuditBlock, AuditReport, CanonicalIntegrityReport, HistoricalAuditReport, IntegrityStatus,
    },
};

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
struct AuditMeta<'a> {
    chain_id: &'a str,
    guardian_id: &'a str,
    report_time: i64,
    export_time: i64,
    block_span: u64,
    total_tx: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
struct AuditJson<'a> {
    meta: AuditMeta<'a>,
    blocks: &'a [AuditBlock],
}

/// Build *canonical* JSON (pretty-printed with 4-space indents) and return the bytes.
pub fn build_json(report: &AuditReport, total_tx: u64, export_time: i64) -> io::Result<Vec<u8>> {
    // ---- meta ------------------------------------------------------------
    let span = report.blocks.len() as u64;
    let snapshot_ts = report
        .blocks
        .first()
        .map(|b| i64::try_from(b.timestamp).unwrap_or(i64::MAX))
        .unwrap_or(0);

    let meta = AuditMeta {
        chain_id: GlobalConfiguration::COIN_NAME,
        guardian_id: GlobalConfiguration::GENESIS_VALIDATOR,
        report_time: snapshot_ts,
        export_time,
        block_span: span,
        total_tx,
    };

    let root = AuditJson {
        meta,
        blocks: &report.blocks,
    };

    // Serialize with pretty formatter using 4-space indent
    let mut buf = Vec::new();
    let formatter = PrettyFormatter::with_indent(b"    ");
    let mut ser = Serializer::with_formatter(&mut buf, formatter);
    root.serialize(&mut ser).map_err(io::Error::other)?;
    Ok(buf)
}

/// Serialize the focused integrity report with compact binary evidence.
pub fn build_integrity_json(report: &CanonicalIntegrityReport) -> io::Result<Vec<u8>> {
    build_display_json(report, 2, false)
}

/// Write Option 3's dedicated integrity report to the caller-selected path.
pub fn export_integrity_json<P: AsRef<Path>>(
    report: &CanonicalIntegrityReport,
    path: P,
) -> io::Result<()> {
    let bytes = build_integrity_json(report)?;
    fs::write(path, bytes)
}

/// Serialize Option 4's historical rules and state replay audit.
pub fn build_historical_json(report: &HistoricalAuditReport) -> io::Result<Vec<u8>> {
    if report.status == IntegrityStatus::Incomplete {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Historical audit must have an overall passed or failed result from the hub.",
        ));
    }
    build_display_json(report, report.schema_version.max(3), true)
}

/// Write Option 4's dedicated historical audit to the caller-selected path.
pub fn export_historical_json<P: AsRef<Path>>(
    report: &HistoricalAuditReport,
    path: P,
) -> io::Result<()> {
    let bytes = build_historical_json(report)?;
    fs::write(path, bytes)
}

/// Apply display-only compaction without changing audit decisions or diagnostics.
fn build_display_json(
    report: &impl Serialize,
    schema_version: u32,
    historical: bool,
) -> io::Result<Vec<u8>> {
    let mut value = serde_json::to_value(report).map_err(io::Error::other)?;
    compact_binary_evidence(&mut value, "");
    if let Some(root) = value.as_object_mut() {
        root.insert(
            "schema_version".to_string(),
            serde_json::json!(schema_version),
        );
        let binary_display = if historical {
            serde_json::json!({
                "binary_preview": "first 64 and last 64 hex characters",
                "full_hashes_preserved": true,
                "full_transfer_authorizations_preserved": true,
                "note": "Oversized binary fields use explicitly marked display previews."
            })
        } else {
            serde_json::json!({
                "signature_preview": "first 64 and last 64 hex characters",
                "full_hashes_preserved": true,
                "full_transfer_authorizations_preserved": true,
                "note": "Truncated fields are display evidence, not complete signature material."
            })
        };
        root.insert("binary_display".to_string(), binary_display);
    }
    let mut bytes = Vec::new();
    let formatter = PrettyFormatter::with_indent(b"    ");
    let mut serializer = Serializer::with_formatter(&mut bytes, formatter);
    value.serialize(&mut serializer).map_err(io::Error::other)?;
    Ok(bytes)
}

fn compact_binary_evidence(value: &mut serde_json::Value, field: &str) {
    if matches!(field, "public_key" | "signature" | "genesis_hash") {
        if let Some(items) = value.as_array() {
            let bytes: Option<Vec<u8>> = items
                .iter()
                .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            if let Some(bytes) = bytes {
                *value = serde_json::Value::String(hex::encode(bytes));
            }
        }
        return; // Sender authorization evidence is always complete, never truncated.
    }
    let binary_field = matches!(
        field,
        "guardian_signature" | "prev_block_hash" | "sender" | "receiver" | "wallet_address"
    );
    if binary_field {
        if let Some(items) = value.as_array() {
            let bytes: Option<Vec<u8>> = items
                .iter()
                .map(|item| item.as_u64().and_then(|number| u8::try_from(number).ok()))
                .collect();
            if let Some(bytes) = bytes {
                let wallet_field = matches!(field, "sender" | "receiver" | "wallet_address");
                if wallet_field
                    && let Ok(wallet) = std::str::from_utf8(&bytes)
                    && wallet.chars().all(|character| !character.is_control())
                {
                    *value = serde_json::Value::String(wallet.to_string());
                    return;
                }
                *value = binary_hex_display(&hex::encode(bytes));
                return;
            }
        }
        if let Some(text) = value.as_str()
            && text.len() > 128
            && text.len().checked_rem(2) == Some(0)
            && text.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            *value = binary_hex_display(text);
            return;
        }
    }
    match value {
        serde_json::Value::Object(fields) => {
            for (name, child) in fields {
                compact_binary_evidence(child, name);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                compact_binary_evidence(child, field);
            }
        }
        _ => {}
    }
}

fn binary_hex_display(text: &str) -> serde_json::Value {
    if text.len() <= 128 {
        return serde_json::Value::String(text.to_string());
    }
    let first: String = text.chars().take(64).collect();
    let last_reversed: String = text.chars().rev().take(64).collect();
    let last: String = last_reversed.chars().rev().collect();
    serde_json::json!({
        "encoding": "hex",
        "truncated": true,
        "hex_length": text.len(),
        "preview": format!("{first}...{last}")
    })
}

/// Option 5 is intentionally an allowlist export. Never serialize the raw
/// report: replay evidence can contain addresses, payloads, signatures and paths.
pub fn build_chain_progress_json(
    report: &crate::utility::audit_report_001_hub::ChainProgressReport,
) -> io::Result<Vec<u8>> {
    use serde_json::json;
    let validators: Vec<_> = report
        .validators
        .iter()
        .enumerate()
        .map(|(i, value)| {
            let record = &value["canonical_record"];
            let expiry = value["lease_expiry_height"].as_u64();
            let remaining = value["remaining_height_steps_from_target"].as_u64();
            let reasons: Vec<_> = value["exclusion_reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .filter(|v| {
                    matches!(
                        *v,
                        "not_joined_at_target"
                            | "explicit_exit"
                            | "lease_expired"
                            | "activation_delay"
                    )
                })
                .collect();
            json!({
                "validator_label":format!("validator-{:03}", i.saturating_add(1)),
                "eligible_next_height":value["eligible_next_height"].as_bool(),
                "join_height":record["join_height"].as_u64(),
                "last_confirmed_renewal_height":record["last_renew_height"].as_u64(),
                "exit_height":record["exit_height"].as_u64(),
                "lease_expiry_height":expiry,
                "remaining_height_steps_from_target":remaining,
                "last_valid_height_is_inclusive":true,
                "exclusion_reasons":reasons,
                "renewal_warning":value["eligible_next_height"].as_bool() == Some(true)
                    && remaining.is_some_and(|n| n <= 3)
            })
        })
        .collect();
    let checks: Vec<_> = report
        .findings
        .checks
        .iter()
        .map(safe_diagnostic_check)
        .collect();
    let historical = report.historical.as_ref().map(|h| {
        let problems: Vec<_> = h
            .history_problems
            .iter()
            .chain(h.selected.problematic_blocks.iter())
            .map(|block| {
                json!({
                    "height":block.height, "status":block.status,
                    "checks":block.checks.iter().map(safe_diagnostic_check).collect::<Vec<_>>()
                })
            })
            .collect();
        json!({
            "completion_status":h.status,
            "replay_end":h.replay_end, "replayed_through":h.replayed_through,
            "first_replay_blocker":h.first_replay_blocker,
            "selected_start":h.selected.start, "selected_end":h.selected.end,
            "selected_passed_blocks":h.selected.passed_blocks,
            "selected_failed_blocks":h.selected.failed_blocks,
            "selected_incomplete_blocks":h.selected.incomplete_blocks,
            "history_incomplete_blocks":h.history_incomplete_blocks,
            "history_incomplete_ranges":h.history_incomplete_ranges,
            "problems":problems
        })
    });
    let projections: Vec<_> = report.committee_projection_without_renewals.iter().map(|v| json!({
        "height":v["height"].as_u64(),
        "eligible_proposers":v["eligible_proposers"].as_u64(),
        "required_runtime_participants":v["required_runtime_participants_by_current_helper"].as_u64()
    })).collect();
    let root = json!({
        "schema_version":4, "audit_kind":"block_diagnostics",
        "generated_at_unix_secs":report.generated_at_unix_secs,
        "status":report.status, "persisted_checks_status":report.persisted_checks_status,
        "read_consistency":"single_read_only_rocksdb_snapshot",
        "tip_height":report.tip_height, "next_height":report.next_height,
        "compiled_policy":safe_numeric_evidence(&report.compiled_policy),
        "checks":checks, "validators":validators,
        "committee_projection_without_renewals":projections,
        "projection_assumption":"No new renewals, joins or exits; this is conditional risk, not a prediction.",
        "historical":historical,
        "not_tested":[
            "Live peer connectivity, identities and quorum",
            "Live sync gates, mempool and in-memory validator cache",
            "Scheduler delays, locks, failover execution and last runtime rejection",
            "Actual puzzle solving, signing, publication and remote acceptance",
            "Disk capacity/writes, cross-node clock agreement and future availability"
        ],
        "limitations":[
            "Use a stable checkpoint or stopped-node database; persisted evidence cannot establish live readiness.",
            "Historical checks use the compiled rules and local genesis; no independent network checkpoint is authenticated.",
            "A passed persisted check is not proof of future progress. Overall readiness remains incomplete without runtime evidence.",
            "Validator labels are report-local and are not stable cross-report identifiers.",
            "Diagnostics are read-only. Repairs and runtime fault simulations are not performed."
        ],
        "privacy":{
            "export_mode":"allowlisted_share_safe_summary",
            "wallet_addresses_exported":false, "transaction_payloads_exported":false,
            "signatures_exported":false, "local_paths_exported":false,
            "account_balances_and_transaction_amounts_exported":false,
            "raw_error_text_exported":false, "block_hashes_exported":false,
            "note":"Heights, timing configuration, counts and statuses reveal operational metadata; review before sharing."
        }
    });
    serde_json::to_vec_pretty(&root).map_err(io::Error::other)
}

fn safe_diagnostic_check(
    check: &crate::utility::audit_report_001_hub::IntegrityCheck,
) -> serde_json::Value {
    // Historical expected/actual numbers can include account amounts. Export
    // evidence only for specifically selected structural/readiness checks.
    let evidence_allowed = matches!(
        check.check.as_str(),
        "tip_metadata_encoding"
            | "tip_pointer_agreement"
            | "next_height_representable"
            | "canonical_tip_height"
            | "canonical_tip_hash"
            | "next_parent_projection"
            | "complete_canonical_replay"
            | "persisted_validator_state_matches_replay"
            | "next_height_has_canonical_proposer"
            | "round_has_puzzle_and_build_budget"
            | "proposal_window_has_puzzle_and_build_budget"
            | "block_height_mismatch"
            | "canonical_hash_length_mismatch"
    );
    let evidence = |value: &serde_json::Value| {
        if evidence_allowed {
            safe_numeric_evidence(value)
        } else {
            serde_json::json!({"detail_omitted":true})
        }
    };
    serde_json::json!({
        "code":check.check,
        "status":check.status,
        "expected":evidence(&check.expected),
        "actual":evidence(&check.actual),
        "guidance": match check.check.as_str() {
            "next_height_has_canonical_proposer" => "If failed, inspect lease expiry, exits and activation delays. Peer connectivity cannot replace canonical eligibility.",
            "persisted_validator_state_matches_replay" => "Stored validator state disagrees with canonical replay. Preserve the database and inspect before choosing a repair.",
            "replay_budget" => "Increase the explicit replay budget and rerun; no complete state assessment was made.",
            "complete_canonical_replay" | "next_committee_dependency" => "Inspect historical problems and the first replay blocker; eligibility cannot be trusted from incomplete replay.",
            "tip_pointer_agreement" | "canonical_tip_height" | "canonical_tip_hash" | "next_parent_projection" => "Canonical metadata or block lookup paths disagree. Preserve a checkpoint; do not force a new tip.",
            "round_has_puzzle_and_build_budget" | "proposal_window_has_puzzle_and_build_budget" => "Review compiled timing parameters. This does not measure actual runtime latency.",
            _ => "Use this check code, status and affected height to investigate locally. Raw record and error text are omitted for privacy."
        }
    })
}

/// Only scalar numeric/boolean evidence and explicitly allowed object fields
/// cross the privacy boundary. Byte arrays, arbitrary text and record objects do not.
fn safe_numeric_evidence(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        Value::Object(fields) => {
            let allowed = [
                "through",
                "blocker",
                "min",
                "max",
                "height",
                "index",
                "count",
                "block_interval_secs",
                "failover_window_secs",
                "lease_blocks",
                "configured_renew_interval_blocks",
                "build_slack_secs",
            ];
            let output: serde_json::Map<String, Value> = fields
                .iter()
                .filter(|(key, _)| allowed.contains(&key.as_str()))
                .map(|(key, field_value)| (key.clone(), safe_numeric_evidence(field_value)))
                .collect();
            if output.is_empty() {
                serde_json::json!({"detail_omitted":true})
            } else {
                Value::Object(output)
            }
        }
        Value::String(_) | Value::Array(_) => serde_json::json!({"detail_omitted":true}),
    }
}

pub fn export_chain_progress_json<P: AsRef<Path>>(
    report: &crate::utility::audit_report_001_hub::ChainProgressReport,
    path: P,
) -> io::Result<()> {
    fs::write(path, build_chain_progress_json(report)?)
}
