//! src/commandline/s_17_debug_audit_report.rs

use crate::runtime::p2p_006_sync_runtime::NodeOpts;
use crate::storage::rocksdb_000_directory::DirectoryDB;
use crate::utility::alpha_002_error_detection_system::ErrorDetection;
use crate::utility::audit_report_001_hub::{
    AuditReport, HistoricalAuditOptions, HistoricalAuditReport, IntegrityStatus,
    MAX_INTEGRITY_AUDIT_BLOCKS,
};
use crate::utility::audit_report_003_json::{export_historical_json, export_integrity_json};
use crate::utility::logging_data::JsonLogger;
use colored::Colorize;
use std::io::{self, Write};
use std::path::Path;

/// Section 17: Debug Audit Report.
pub struct S17DebugAuditReport;

impl S17DebugAuditReport {
    pub fn new() -> Self {
        Self
    }

    pub fn debug_audit_report(
        &mut self,
        opts: &NodeOpts,
        json_logger: &JsonLogger,
    ) -> Result<(), ErrorDetection> {
        loop {
            let answer = read_audit_input("Do you want to audit your blockchain? (yes/no): ")?;
            match answer.to_lowercase().as_str() {
                "yes" | "y" => {
                    let directories =
                        DirectoryDB::from_node_opts(opts).map_err(ErrorDetection::from)?;
                    match directories.create_audit_reports_directory() {
                        Ok(()) => println!(
                            "✅ Audit reports directory is ready: {}",
                            directories.audit_reports_path.display()
                        ),
                        Err(error) => {
                            println!(
                                "❌ Failed to set up audit reports directory: {error}\nAborting audit."
                            );
                            return Err(ErrorDetection::from(error));
                        }
                    }
                    break;
                }
                "no" | "n" => return Ok(()),
                _ => println!("{}", "⚠️  Enter yes or no.".yellow()),
            }
        }

        // Select first so each mode can enforce its own range limit.
        println!();
        println!("{}", "Select audit export:".cyan());
        println!("  {} Export as JSON", "1)".yellow());
        println!("  {} Export as PDF", "2)".yellow());
        println!(
            "  {} Export canonical integrity audit as JSON",
            "3)".yellow()
        );
        println!(
            "  {} Export historical validation audit as JSON",
            "4)".yellow()
        );
        println!("  {} Block diagnostics", "5)".yellow());
        println!("  {} Back to menu", "6)".yellow());

        let choice = loop {
            let input = read_audit_input("\n⏳ Enter choice (1–6): ")?;
            match input.as_str() {
                "1" | "2" | "3" | "4" | "5" => break input,
                "6" => {
                    println!("{}", "🚪 Returning to main menu…".red());
                    return Ok(());
                }
                _ => println!("{}", "⚠️  Enter 1, 2, 3, 4, 5, or 6.".yellow()),
            }
        };
        let integrity = choice == "3";
        let historical = choice == "4";
        let focused_range = integrity || historical;

        let directory_path = loop {
            let input = read_audit_input(
                "Enter the directory path where you want to store the audit reports: ",
            )?;
            if Path::new(&input).is_dir() {
                break input;
            }
            println!(
                "{}",
                "⚠️  Invalid directory path. Please enter an existing directory.".yellow()
            );
        };

        let blockchain_db_path = loop {
            let input = read_audit_input(
                "Enter the FULL path to your blockchain database folder (e.g. C:/Users/You/AppData/.../002.blockchain_db): ",
            )?;
            if Path::new(&input).is_dir() {
                break input;
            }
            println!(
                "{}",
                "⚠️  Invalid path. Please enter an existing database folder.".yellow()
            );
        };

        if integrity {
            println!(
                "Read-only integrity audit: use a stopped node's database or a stable RocksDB checkpoint."
            );
            println!(
                "Checks the selected blocks and their canonical parent boundary; writes no database changes."
            );
        }

        if historical {
            println!(
                "Read-only historical audit: use a stopped node's database or a stable RocksDB checkpoint."
            );
            println!(
                "Replays history from genesis through the selected end height in memory; writes no database changes."
            );
        }

        if choice == "5" {
            println!(
                "Read-only snapshot audit: use a stable RocksDB checkpoint or a stopped-node database."
            );
            println!(
                "Checks persisted history and next-block readiness. Live runtime checks are NOT TESTED."
            );
            let report = AuditReport::audit_chain_progress_with_path(
                &blockchain_db_path,
                &HistoricalAuditOptions { max_replay_height: MAX_HISTORICAL_REPLAY_HEIGHT },
                |tip| {
                    println!("Stored tip height: {tip}");
                    if let Some(next) = tip.checked_add(1) {
                        println!("Next block: {next} (not stored yet; do not include it in the range).");
                    }
                    println!("Select up to {MAX_INTEGRITY_AUDIT_BLOCKS} stored blocks. Enter the same height twice for one block.");
                    println!("Canonical state will also replay from genesis through tip {tip} to check current next-block readiness.");
                    let start = read_block_height("Please enter the first block height: ", if tip == 0 { 0 } else { 1 }, tip)?;
                    let maximum_end = start.saturating_add(MAX_INTEGRITY_AUDIT_BLOCKS - 1).min(tip);
                    let end = read_block_height("Please enter the last block height: ", start, maximum_end)?;
                    println!("Selected blocks: {start} through {end} ({} blocks).", end.saturating_sub(start).saturating_add(1));
                    Ok((start, end))
                },
                |height, end| {
                    if height % 1000 == 0 || height == end {
                        println!("Progress audit replay: {height}/{end}");
                    }
                },
            ).map_err(|_error| {
                drop(json_logger.log_error_event("audit", "BlockDiagnosticsFailed",
                    "Read-only diagnostics could not complete. Check database access, matching configuration and replay limits locally."));
                ErrorDetection::ValidationError {
                    message: "Block diagnostics could not complete; check database access, matching configuration and replay limits. Raw details suppressed for privacy.".into(),
                    tx_id: None,
                }
            })?;
            let output = Path::new(&directory_path).join("block_diagnostics.json");
            crate::utility::audit_report_003_json::export_chain_progress_json(&report, &output)
                .map_err(|_| ErrorDetection::ValidationError {
                    message: "Block diagnostics export failed; check the selected output directory and free space.".into(),
                    tx_id: None,
                })?;
            println!("Wrote block_diagnostics.json to the selected directory.");
            println!(
                "Tip: {:?} | Next height: {:?}",
                report.tip_height, report.next_height
            );
            println!(
                "Persisted diagnostics: {:?}",
                report.persisted_checks_status
            );
            println!("Live runtime readiness: NOT TESTED by this database audit.");
            for check in &report.findings.checks {
                if check.status != IntegrityStatus::Passed {
                    println!("{:?}: {}", check.status, check.check);
                }
            }
            for (index, validator) in report.validators.iter().enumerate() {
                let remaining = validator["remaining_height_steps_from_target"].as_u64();
                if validator["eligible_next_height"].as_bool() == Some(true)
                    && remaining.is_some_and(|steps| steps <= 3)
                {
                    println!(
                        "WARNING: validator-{:03} has {:?} height steps of lease remaining after the next target.",
                        index.saturating_add(1),
                        remaining
                    );
                }
            }
            println!(
                "See the JSON for runtime exclusions, historical findings and lease warnings."
            );
            println!("A clean persisted audit is not proof of live or future progress.");
            return Ok(());
        }

        let (start, end) = read_audit_range(focused_range, historical)?;

        if historical {
            run_historical_audit(
                &blockchain_db_path,
                &directory_path,
                start,
                end,
                json_logger,
            )?;
        } else if integrity {
            let report =
                AuditReport::audit_integrity_range_with_path(&blockchain_db_path, start, end)
                    .inspect_err(|error| {
                        drop(json_logger.log_error_event(
                            "audit",
                            "IntegrityAuditFailed",
                            &error.to_string(),
                        ));
                    })?;
            let output = Path::new(&directory_path).join("canonical_integrity_report.json");
            export_integrity_json(&report, &output).map_err(|error| {
                drop(json_logger.log_error_event(
                    "audit",
                    "ExportIntegrityJsonFailed",
                    &error.to_string(),
                ));
                ErrorDetection::from(error)
            })?;

            println!("Wrote {}.", output.display());
            match report.status {
                IntegrityStatus::Passed => println!(
                    "{}",
                    "✅ All selected heights passed the defined integrity checks.".green()
                ),
                IntegrityStatus::Failed => println!(
                    "{}",
                    "❌ Integrity failures found. See the JSON for full evidence.".red()
                ),
                IntegrityStatus::Incomplete => println!(
                    "{}",
                    "⚠️  Integrity verification is incomplete. See the JSON for details.".yellow()
                ),
            }
            println!(
                "Checked: {} | Passed: {} | Failed: {} | Incomplete-only: {}",
                report.checked_blocks,
                report.passed_blocks,
                report.failed_blocks,
                report.incomplete_blocks
            );
            println!(
                "Heights with incomplete checks (including failed heights): {}",
                report.heights_with_incomplete_checks.len()
            );
            if let Some(height) = report.first_failure_height {
                println!("First failed height: {height}");
            }
            if let Some(height) = report.first_problem_height {
                println!("First failed or incomplete height: {height}");
            }
        } else {
            // Preserve the existing detailed JSON/PDF loaders and export formats.
            let report = AuditReport::load_range_with_path(&blockchain_db_path, start, end)
                .inspect_err(|error| {
                    drop(json_logger.log_error_event(
                        "audit",
                        "LoadRangeFailed",
                        &error.to_string(),
                    ));
                })?;
            let (output, result, event) = if choice == "1" {
                let output = Path::new(&directory_path).join("audit_report.json");
                let result = report.export_json(&output);
                (output, result, "ExportJsonFailed")
            } else {
                let output = Path::new(&directory_path).join("audit_report.pdf");
                let result = report.export_pdf(&output);
                (output, result, "ExportPdfFailed")
            };
            result.inspect_err(|error| {
                drop(json_logger.log_error_event("audit", event, &error.to_string()));
            })?;
            println!("{}", format!("✅ Wrote {}.", output.display()).green());
        }

        println!("{}", "🚪 Exiting the audit generator.".red());
        Ok(())
    }
}

impl Default for S17DebugAuditReport {
    fn default() -> Self {
        Self::new()
    }
}

/// Propagate terminal failures and stop on EOF instead of repeatedly prompting.
fn read_audit_input(prompt: &str) -> Result<String, ErrorDetection> {
    print!("{prompt}");
    io::stdout().flush().map_err(ErrorDetection::from)?;
    let mut input = String::new();
    let bytes_read = io::stdin()
        .read_line(&mut input)
        .map_err(ErrorDetection::from)?;
    if bytes_read == 0 {
        return Err(ErrorDetection::from(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Audit input closed before a selection was received.",
        )));
    }
    Ok(input.trim().to_string())
}

// Matches the historical audit hub's hard replay limit. Selected ranges still
// use MAX_INTEGRITY_AUDIT_BLOCKS; replay includes all preceding history.
const MAX_HISTORICAL_REPLAY_HEIGHT: u64 = 10_000_000;

// Preserve Options 1 and 2's existing end-minus-start limit of 250.
const MAX_LEGACY_AUDIT_BLOCKS: u64 = 251;

fn read_block_height(prompt: &str, minimum: u64, maximum: u64) -> Result<u64, ErrorDetection> {
    loop {
        let input = read_audit_input(prompt)?;
        if !input.is_empty()
            && input.bytes().all(|byte| byte.is_ascii_digit())
            && let Ok(height) = input.parse::<u64>()
            && (minimum..=maximum).contains(&height)
        {
            return Ok(height);
        }
        println!("⚠️  Enter one whole block height from {minimum} to {maximum}.");
    }
}

fn read_audit_range(focused: bool, historical: bool) -> Result<(u64, u64), ErrorDetection> {
    let minimum = if focused { 1 } else { 0 };
    let maximum = if historical {
        MAX_HISTORICAL_REPLAY_HEIGHT
    } else {
        u64::MAX
    };
    let max_blocks = if focused {
        MAX_INTEGRITY_AUDIT_BLOCKS
    } else {
        MAX_LEGACY_AUDIT_BLOCKS
    };
    println!("Enter the same height twice to select one block.");
    println!("You can select up to {max_blocks} blocks per report.");
    let start = read_block_height("Please enter the first block height: ", minimum, maximum)?;
    let last_allowed = start
        .saturating_add(max_blocks.saturating_sub(1))
        .min(maximum);
    let end = read_block_height("Please enter the last block height: ", start, last_allowed)?;
    Ok((start, end))
}

fn run_historical_audit(
    blockchain_db_path: &str,
    directory_path: &str,
    start: u64,
    end: u64,
    json_logger: &JsonLogger,
) -> Result<(), ErrorDetection> {
    // The requested end height is the replay work limit; no additional prompt.
    // The hub independently validates the range and its hard replay cap.
    let settings = HistoricalAuditOptions {
        max_replay_height: end,
    };
    println!("Selected heights: {start}–{end}. Replaying genesis through height {end}.");
    let mut next_progress_height = 0u64;
    let report = AuditReport::audit_historical_range_with_progress(
        blockchain_db_path,
        start,
        end,
        &settings,
        |height, last| {
            if height >= next_progress_height || height == last {
                println!("Historical audit scanned height {height} of {last}.");
                next_progress_height = height.saturating_add(100);
            }
        },
    )
    .inspect_err(|error| {
        drop(json_logger.log_error_event("audit", "HistoricalAuditFailed", &error.to_string()));
    })?;
    let output = Path::new(directory_path).join("historical_audit_report.json");
    export_historical_json(&report, &output).map_err(|error| {
        drop(json_logger.log_error_event(
            "audit",
            "ExportHistoricalJsonFailed",
            &error.to_string(),
        ));
        ErrorDetection::from(error)
    })?;
    println!("Wrote {}.", output.display());
    print_historical_summary(&report);
    Ok(())
}

fn print_historical_summary(report: &HistoricalAuditReport) {
    // The overall result includes genesis and all pre-range dependencies.
    match report.status {
        IntegrityStatus::Passed => println!(
            "{}",
            "✅ PASS — Historical rules and state replay checks passed.".green()
        ),
        IntegrityStatus::Failed => println!(
            "{}",
            "❌ FAIL — Required checks failed or could not complete. See the JSON for details."
                .red()
        ),
        // Defensive fallback; the updated hub returns Passed or Failed only.
        IntegrityStatus::Incomplete => println!(
            "{}",
            "❌ FAIL — Historical audit did not complete its required checks.".red()
        ),
    }
    let selected = &report.selected;
    println!(
        "Selected blocks checked: {} | Passed: {} | With failed checks: {} | Unable to complete: {}",
        selected.checked_blocks,
        selected.passed_blocks,
        selected.failed_blocks,
        selected.incomplete_blocks
    );
    if !selected.heights_with_incomplete_checks.is_empty() {
        println!(
            "Selected blocks with checks that could not complete: {}",
            selected.heights_with_incomplete_checks.len()
        );
    }
    if let Some(height) = selected.first_failure_height {
        println!("First selected block with a failed check: {height}");
    }
    if let Some(height) = selected.first_problem_height {
        println!("First selected block requiring attention: {height}");
    }
    match report.replayed_through {
        Some(height) if height == report.replay_end => {
            println!("State replay completed through block {height}.");
        }
        Some(height) => println!(
            "State replay stopped at block {height}; requested end block: {}.",
            report.replay_end
        ),
        None => println!("State replay could not establish the genesis state."),
    }
    if let Some(height) = report.first_replay_blocker {
        println!("First block preventing replay: {height}.");
    }
    if report.history_incomplete_blocks > 0 {
        println!(
            "Earlier blocks with checks that could not complete: {}",
            report.history_incomplete_blocks
        );
    }
    if let Some(problem) = report.history_problems.first() {
        println!(
            "First earlier block requiring attention: {}",
            problem.height
        );
        println!(
            "Detailed earlier block records in JSON: {}",
            report.history_problems.len()
        );
    }
}
