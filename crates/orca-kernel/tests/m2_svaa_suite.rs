use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use orca_contract::compile_quotient_fix_contract;
use orca_substrate::{SandboxMode, SlotManager};
use orca_types::{
    AdmissionVerdict, AssumeGuarantee, AssuranceTier, AuditFileDiff, AuditFinding, AuditShardKind,
    ContractIR, DEFAULT_HELD_OUT_PREFIX, FindingSeverity, FrameSpec, MAX_AUDIT_SHARD_DIFF_LINES,
    MAX_AUDIT_SHARD_RENDERED_LINES, ObligationIR, OracleEvidence, OracleSpec, OrcaError,
    OrcaResult, RadarClass, ShardVerdict, ShipVerdict, StageContract, TopologyPolicy,
    WorkspacePolicy, sha256_str,
};
use orca_verify::{
    mint_in_toto_link, parse_git_diff_u3, partition_directed_audit_shards,
    probe_advanced_oracle_tools, reduce_audit_verdicts, run_diff_scoped_mutation_test, scan_source,
    scan_workspace_paths, verify_in_toto_chain,
};
use tempfile::TempDir;

fn git_cmd(repo: &Path, args: &[&str]) -> OrcaResult<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .map_err(|e| OrcaError::Io(format!("git failed: {e}")))?;
    if !out.status.success() {
        return Err(OrcaError::Internal(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn synthetic_file_diff(rel_path: &str, crate_name: &str, tier_tag: &str, changed_lines: usize) -> AuditFileDiff {
    // Build compact `-U3` hunks representing `changed_lines` additions without bloating test memory.
    let mut hunks = Vec::new();
    let mut rem = changed_lines;
    let mut line_cursor = 1usize;
    while rem > 0 {
        let chunk = rem.min(250);
        let mut hunk = format!("@@ -{line_cursor},3 +{line_cursor},{chunk} @@\n");
        for i in 0..chunk {
            hunk.push_str(&format!("+    let line_{} = {};\n", line_cursor + i, i));
        }
        hunks.push(hunk);
        line_cursor += chunk + 10;
        rem -= chunk;
    }
    AuditFileDiff {
        rel_path: rel_path.to_string(),
        crate_name: crate_name.to_string(),
        tier_tag: tier_tag.to_string(),
        added_lines: changed_lines,
        removed_lines: 0,
        hunks_u3: hunks,
    }
}

#[test]
fn m2_gate_1_slice10_audit_sharder_reduces_28258l_peak_below_2000l() -> OrcaResult<()> {
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/isor-studio.policy.toml");
    let isor_policy = WorkspacePolicy::load_from_path(&policy_path)?;

    // Part A: Replay the EXACT Slice 10 multi-crate diff volume that collapsed into 28,258L in v1.4.0!
    // Backend: 6 crates totaling 15,786L; UI: 3 crates totaling 2,749L; Glue: isor-app 1,294L.
    let slice10_diffs = vec![
        synthetic_file_diff("crates/isor-plugin-host/src/host.rs", "isor-plugin-host", "backend", 2900),
        synthetic_file_diff("crates/isor-plugin-host/tests/host_rt.rs", "isor-plugin-host", "backend", 700),
        synthetic_file_diff("crates/isor-plugin-bridge/src/worker.rs", "isor-plugin-bridge", "backend", 2600),
        synthetic_file_diff("crates/isor-plugin-bridge/src/shm.rs", "isor-plugin-bridge", "backend", 800),
        synthetic_file_diff("crates/isor-engine/src/engine.rs", "isor-engine", "backend", 2400),
        synthetic_file_diff("crates/isor-engine/src/rt/plugin_node.rs", "isor-engine", "backend", 900),
        synthetic_file_diff("crates/isor-session/src/backend.rs", "isor-session", "backend", 2800),
        synthetic_file_diff("crates/isor-session/tests/plugin_session.rs", "isor-session", "backend", 686),
        synthetic_file_diff("crates/isor-catalog/src/scanner.rs", "isor-catalog", "backend", 1100),
        synthetic_file_diff("crates/isor-harness/src/crew.rs", "isor-harness", "backend", 900),
        synthetic_file_diff("crates/isor-mixer-ui/src/macro_rack.rs", "isor-mixer-ui", "ui", 1350),
        synthetic_file_diff("crates/isor-workspace/src/shell.rs", "isor-workspace", "ui", 999),
        synthetic_file_diff("crates/isor-chat-ui/src/feed.rs", "isor-chat-ui", "ui", 400),
        synthetic_file_diff("crates/isor-app/src/main.rs", "isor-app", "glue", 148),
        synthetic_file_diff("crates/isor-app/tests/clap_sandbox_e2e.rs", "isor-app", "glue", 1146),
    ];

    let shards = partition_directed_audit_shards(
        &slice10_diffs,
        None,
        None,
        &[],
        None,
        &isor_policy,
        Some(MAX_AUDIT_SHARD_DIFF_LINES),
    );

    let domain_shards: Vec<_> = shards
        .iter()
        .filter(|s| s.kind == AuditShardKind::Domain)
        .collect();
    let seam_shards: Vec<_> = shards
        .iter()
        .filter(|s| s.kind == AuditShardKind::GlobalSeam)
        .collect();
    assert_eq!(seam_shards.len(), 1, "must emit exactly 1 Global Seam Shard");

    // Backend MUST split into multiple bounded shards (never collapsed into 1 mega-shard by isor-harness!).
    let backend_shards: Vec<_> = domain_shards
        .iter()
        .filter(|s| s.tier_tag == "backend")
        .collect();
    assert!(
        backend_shards.len() >= 8,
        "15,786L backend diff must partition into >=8 bounded shards, got {}",
        backend_shards.len()
    );
    assert!(backend_shards.iter().all(|s| s.owner_role == "backend"));

    let ui_shards: Vec<_> = domain_shards.iter().filter(|s| s.tier_tag == "ui").collect();
    assert!(!ui_shards.is_empty());
    assert!(ui_shards.iter().all(|s| s.owner_role == "frontend"));

    let glue_shards: Vec<_> = domain_shards
        .iter()
        .filter(|s| s.tier_tag == "glue")
        .collect();
    assert!(!glue_shards.is_empty());
    assert!(glue_shards.iter().all(|s| s.owner_role == "core"));

    let mut peak_rendered = 0usize;
    for s in &shards {
        peak_rendered = peak_rendered.max(s.total_lines);
        assert!(
            s.total_lines <= MAX_AUDIT_SHARD_RENDERED_LINES,
            "shard {} exceeded {MAX_AUDIT_SHARD_RENDERED_LINES}L hard ceiling: {}L",
            s.shard_id,
            s.total_lines
        );
        assert!(
            !s.markdown.contains("## 3B"),
            "shard {} must NOT contain duplicate ## 3B body section",
            s.shard_id
        );
    }
    eprintln!(
        "[M2 HIGH-VOLUME SHARDER] total_shards={} (domain={}, seam=1) backend_shards={} peak_rendered={}L",
        shards.len(),
        domain_shards.len(),
        backend_shards.len(),
        peak_rendered
    );

    // Part B: Hermetic multi-tier git diff parsed via `parse_git_diff_u3` + `scan_workspace_paths` + sharder!
    let tmp = TempDir::new()?;
    let git_repo = tmp.path().join("multi-tier-git");
    fs::create_dir_all(git_repo.join("crates/demo-engine/src/rt"))?;
    fs::create_dir_all(git_repo.join("crates/demo-ui/src"))?;
    fs::create_dir_all(git_repo.join("crates/demo-app/src"))?;
    fs::write(
        git_repo.join("crates/demo-engine/src/rt/dsp.rs"),
        "pub fn tick(x: f32) -> f32 { x }\n",
    )?;
    fs::write(
        git_repo.join("crates/demo-ui/src/view.rs"),
        "pub fn label() -> &'static str { \"ok\" }\n",
    )?;
    fs::write(
        git_repo.join("crates/demo-app/src/main.rs"),
        "fn main() {}\n",
    )?;

    git_cmd(&git_repo, &["init", "-q"])?;
    git_cmd(&git_repo, &["config", "user.email", "ci@orca.local"])?;
    git_cmd(&git_repo, &["config", "user.name", "Orca CI"])?;
    git_cmd(&git_repo, &["add", "."])?;
    git_cmd(&git_repo, &["commit", "-q", "-m", "base"])?;
    let base_sha = git_cmd(&git_repo, &["rev-parse", "HEAD"])?;

    fs::write(
        git_repo.join("crates/demo-engine/src/rt/dsp.rs"),
        "pub fn tick(x: f32) -> f32 {\n    let gain = x * 0.5;\n    gain.clamp(-1.0, 1.0)\n}\n",
    )?;
    fs::write(
        git_repo.join("crates/demo-ui/src/view.rs"),
        "pub fn label() -> &'static str {\n    \"updated\"\n}\n",
    )?;
    fs::write(
        git_repo.join("crates/demo-app/src/main.rs"),
        "fn main() {\n    let _ = 1 + 1;\n}\n",
    )?;
    git_cmd(&git_repo, &["add", "."])?;
    git_cmd(&git_repo, &["commit", "-q", "-m", "head"])?;
    let head_sha = git_cmd(&git_repo, &["rev-parse", "HEAD"])?;

    let real_diffs = parse_git_diff_u3(&git_repo, &base_sha, &head_sha, &isor_policy.topology)?;
    assert_eq!(real_diffs.len(), 3, "expected all 3 modified files in git diff");
    let rels: Vec<String> = real_diffs.iter().map(|d| d.rel_path.clone()).collect();
    let radar = scan_workspace_paths(&git_repo, &rels, &isor_policy.radar)?;
    let real_shards = partition_directed_audit_shards(
        &real_diffs,
        None,
        None,
        &radar,
        None,
        &isor_policy,
        Some(MAX_AUDIT_SHARD_DIFF_LINES),
    );
    let real_peak = real_shards.iter().map(|s| s.total_lines).max().unwrap_or(0);
    assert!(real_peak > 0 && real_peak < 2000);
    eprintln!(
        "[M2 HERMETIC GIT DIFF] files={} shards={} peak_rendered={}L radar_hits={}",
        real_diffs.len(),
        real_shards.len(),
        real_peak,
        radar.len()
    );

    Ok(())
}

#[test]
fn m2_gate_2_slice10_2p0_7p1_radar_reducer_and_quotient_fix_loop() -> OrcaResult<()> {
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/isor-studio.policy.toml");
    let isor_policy = WorkspacePolicy::load_from_path(&policy_path)?;

    // 1. 0-Token Static Radar mechanically catches Slice 10 P0-1, P0-2, P1-5, and P0 security/layer faults via Policy-as-Data!
    let p0_1_src = r#"
pub fn process_block(&self) {
    let prev = self.in_use.fetch_add(1, Ordering::AcqRel);
    let shm = unsafe { &mut *self.shm_ptr };
    let _ = (prev, shm);
}
"#;
    let r1 = scan_source(
        "crates/isor-plugin-host/src/rt/slot.rs",
        p0_1_src,
        &isor_policy.radar,
    );
    assert!(r1.iter().any(|h| h.rule_id == "RADAR-RT-FETCH-ADD-CLAIM"));
    assert!(r1.iter().any(|h| h.rule_id == "RADAR-UNSAFE-MUT-ALIAS"));

    let p0_2_src = r#"
pub fn detach_worker_reference_locked(&mut self) {
    unsafe { std::ptr::write_bytes(self.shm_header, 0, 1); }
}
"#;
    let r2 = scan_source(
        "crates/isor-plugin-host/src/host.rs",
        p0_2_src,
        &isor_policy.radar,
    );
    assert!(r2.iter().any(|h| h.rule_id == "RADAR-UNSAFE-ZERO"));

    let mut bloated_main = String::new();
    for i in 0..170 {
        bloated_main.push_str(&format!("// line {i}\n"));
    }
    let r_main = scan_source(
        "crates/isor-app/src/main.rs",
        &bloated_main,
        &isor_policy.radar,
    );
    assert!(r_main.iter().any(|h| h.rule_id == "RADAR-ENTRYPOINT-BLOAT"));

    let bad_ui = "use isor_engine::AudioEngine;\npub fn leaked() {}\n";
    let r_ui = scan_source(
        "crates/isor-mixer-ui/src/rack.rs",
        bad_ui,
        &isor_policy.radar,
    );
    assert!(r_ui.iter().any(|h| h.class == RadarClass::ScopeOrBoundaryBreach));

    // 2. Feed all 2 P0 + 7 P1 Slice 10 findings (PLUS cross-shard duplicates!) into Deterministic Reducer.
    let backend_verdict = ShardVerdict {
        shard_id: "audit-s1-backend".into(),
        owner_role: "backend".into(),
        findings: vec![
            AuditFinding {
                finding_id: "P0-1".into(),
                severity: FindingSeverity::P0,
                stage_id: "stage.isor-plugin-host".into(),
                rel_path: "crates/isor-plugin-host/src/rt/slot.rs".into(),
                symbol_hint: Some("RtPluginSlotHandle::process_block".into()),
                obligation_id: Some("OBL-RT-SHM".into()),
                description: "Offline export aliases live RT SHM; fetch_add used instead of compare_exchange".into(),
            },
            AuditFinding {
                finding_id: "P0-2".into(),
                severity: FindingSeverity::P0,
                stage_id: "stage.isor-plugin-host".into(),
                rel_path: "crates/isor-plugin-host/src/host.rs".into(),
                symbol_hint: Some("begin_reload_and_drain_rt".into()),
                obligation_id: Some("OBL-RELOAD-SAFE".into()),
                description: "Unsafe ptr::write_bytes on live Atomic SHM after ignored drain timeout".into(),
            },
            AuditFinding {
                finding_id: "P1-1".into(),
                severity: FindingSeverity::P1,
                stage_id: "stage.isor-engine".into(),
                rel_path: "crates/isor-engine/src/engine.rs".into(),
                symbol_hint: Some("AudioEngine::set_active_ab_slot".into()),
                obligation_id: Some("OBL-AB-ISOLATION".into()),
                description: "SetAbSlot/ToggleAbSlot does not resync CLAP params & plugin IDs".into(),
            },
            AuditFinding {
                finding_id: "P1-2".into(),
                severity: FindingSeverity::P1,
                stage_id: "stage.isor-session".into(),
                rel_path: "crates/isor-session/src/backend.rs".into(),
                symbol_hint: Some("handle_reload_track_plugin".into()),
                obligation_id: Some("OBL-STATE-ORDER".into()),
                description: "Race with async PluginRuntimeForwarder after releasing sync_guard".into(),
            },
            AuditFinding {
                finding_id: "P1-3".into(),
                severity: FindingSeverity::P1,
                stage_id: "stage.isor-plugin-bridge".into(),
                rel_path: "crates/isor-plugin-bridge/src/worker.rs".into(),
                symbol_hint: Some("RT_CONTROL_PARAM_QUEUE_CAPACITY".into()),
                obligation_id: Some("OBL-PARAM-QUEUE".into()),
                description: "Fixed 128-entry param queue silently drops params for >128-param CLAP plugins".into(),
            },
            AuditFinding {
                finding_id: "P1-4".into(),
                severity: FindingSeverity::P1,
                stage_id: "stage.isor-session".into(),
                rel_path: "crates/isor-session/src/backend.rs".into(),
                symbol_hint: Some("SessionBackend::update_plugin_catalog".into()),
                obligation_id: Some("OBL-CATALOG-RECONCILE".into()),
                description: "Catalog rescan does not reconcile existing external CLAP slots".into(),
            },
        ],
    };

    let core_verdict = ShardVerdict {
        shard_id: "audit-s2-glue".into(),
        owner_role: "core".into(),
        findings: vec![AuditFinding {
            finding_id: "P1-5".into(),
            severity: FindingSeverity::P1,
            stage_id: "stage.isor-app".into(),
            rel_path: "crates/isor-app/src/main.rs".into(),
            symbol_hint: Some("main".into()),
            obligation_id: Some("OBL-APP-BOOT".into()),
            description: "--autoplay runs before catalog hydration; sync_session_graphs skipped outside verify_boot".into(),
        }],
    };

    let ui_verdict = ShardVerdict {
        shard_id: "audit-s3-ui".into(),
        owner_role: "frontend".into(),
        findings: vec![
            AuditFinding {
                finding_id: "P1-6".into(),
                severity: FindingSeverity::P1,
                stage_id: "stage.isor-mixer-ui".into(),
                rel_path: "crates/isor-mixer-ui/src/macro_rack.rs".into(),
                symbol_hint: Some("MacroRackView".into()),
                obligation_id: Some("OBL-UI-STATE".into()),
                description: "runtime_states lookup missing ext_plugin_id.is_some() check".into(),
            },
            AuditFinding {
                finding_id: "P1-7".into(),
                severity: FindingSeverity::P1,
                stage_id: "stage.isor-mixer-ui".into(),
                rel_path: "crates/isor-mixer-ui/src/macro_rack.rs".into(),
                symbol_hint: Some("render_clap_picker_bar".into()),
                obligation_id: Some("OBL-UI-LAYOUT".into()),
                description: "Unbounded flex_wrap().flex_shrink_0() collapses device_strip to 0px".into(),
            },
        ],
    };

    // Global Seam Auditor reports intentional duplicates of P0-1 and P1-5 -> reducer MUST deduplicate cleanly!
    let seam_verdict = ShardVerdict {
        shard_id: "seam:global".into(),
        owner_role: "seam".into(),
        findings: vec![
            AuditFinding {
                finding_id: "P0-1".into(),
                severity: FindingSeverity::P1, // lower severity duplicate -> must stay P0!
                stage_id: "stage.isor-plugin-host".into(),
                rel_path: "crates/isor-plugin-host/src/rt/slot.rs".into(),
                symbol_hint: Some("RtPluginSlotHandle::process_block".into()),
                obligation_id: Some("OBL-RT-SHM".into()),
                description: "Duplicate cross-tier observation of P0-1".into(),
            },
            AuditFinding {
                finding_id: "P1-5".into(),
                severity: FindingSeverity::P1,
                stage_id: "stage.isor-app".into(),
                rel_path: "crates/isor-app/src/main.rs".into(),
                symbol_hint: Some("main".into()),
                obligation_id: Some("OBL-APP-BOOT".into()),
                description: "Duplicate cross-tier observation of P1-5".into(),
            },
        ],
    };

    let report = reduce_audit_verdicts(
        "run-slice-10",
        1,
        &[backend_verdict, core_verdict, ui_verdict, seam_verdict],
        &[],
        &[],
        None,
        None,
        &isor_policy.topology,
    );

    assert_eq!(report.verdict, ShipVerdict::ChangesRequired);
    assert_eq!(report.p0_count, 2, "must deduplicate to exact 2 P0 findings");
    assert_eq!(report.p1_count, 7, "must deduplicate to exact 7 P1 findings");
    assert_eq!(
        report.owners_required,
        vec![
            "backend".to_string(),
            "core".to_string(),
            "frontend".to_string()
        ]
    );

    // 3. Bridge directly into M1 Quotient Fix Contract (`C_slice ⊘ C_passed`)!
    let stage_defs = [
        ("stage.isor-plugin-host", 0u32, "isor-plugin-host", "crates/isor-plugin-host"),
        ("stage.isor-plugin-bridge", 0u32, "isor-plugin-bridge", "crates/isor-plugin-bridge"),
        ("stage.isor-engine", 1u32, "isor-engine", "crates/isor-engine"),
        ("stage.isor-session", 1u32, "isor-session", "crates/isor-session"),
        ("stage.isor-mixer-ui", 1u32, "isor-mixer-ui", "crates/isor-mixer-ui"),
        ("stage.isor-app", 2u32, "isor-app", "crates/isor-app"),
        ("stage.isor-catalog", 0u32, "isor-catalog", "crates/isor-catalog"), // passed stage -> must be dropped!
    ];
    let mut stages = Vec::new();
    for (sid, wave, krate, path) in stage_defs {
        stages.push(StageContract {
            stage_id: sid.into(),
            wave_index: wave,
            crate_name: krate.into(),
            objective: format!("Slice 10 {krate}"),
            frame: FrameSpec::new(
                vec!["docs".into()],
                vec![path.into()],
                vec!["Cargo.lock".into()],
                vec![DEFAULT_HELD_OUT_PREFIX.into()],
            )?,
            assume_guarantee: AssumeGuarantee {
                assumes: vec![],
                guarantees: vec!["passes tests".into()],
            },
            obligations: vec![ObligationIR {
                obligation_id: format!("OBL-{krate}"),
                description: "verify".into(),
                oracle_id: "orc-1".into(),
                required: true,
            }],
            oracles: vec![OracleSpec {
                oracle_id: "orc-1".into(),
                command: vec!["true".into()],
                timeout_secs: 30,
                is_held_out: false,
            }],
            tier: AssuranceTier::Tier2Standard,
        });
    }
    let slice10_contract = ContractIR::new("slice-10".into(), 1, "sha-base".into(), stages)?;
    let r2_fix = compile_quotient_fix_contract(&slice10_contract, &report.deduplicated_findings, 2)?;
    assert_eq!(r2_fix.stages.len(), 6, "passing isor-catalog stage must be dropped");
    assert!(!r2_fix.stages.iter().any(|s| s.crate_name == "isor-catalog"));

    // 4. Round 2 clean verdicts -> ShipVerdict::Approved!
    let clean_r2 = reduce_audit_verdicts(
        "run-slice-10",
        2,
        &[ShardVerdict {
            shard_id: "audit-r2-s1".into(),
            owner_role: "backend".into(),
            findings: vec![],
        }],
        &[],
        &[],
        None,
        None,
        &isor_policy.topology,
    );
    assert_eq!(clean_r2.verdict, ShipVerdict::Approved);
    assert_eq!(clean_r2.p0_count, 0);
    assert_eq!(clean_r2.p1_count, 0);
    Ok(())
}

#[tokio::test]
async fn m2_gate_3_tier_b_held_out_and_tier_bplus_mutation_kill_weak_ai_tests() -> OrcaResult<()> {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let state = tmp.path().join("state");
    fs::create_dir_all(repo.join("src"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"gain_dsp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;

    // Weak AI test: calls `clamp_gain(10, 5)` for 100% line coverage but NEVER asserts the output!
    let weak_src = r#"pub fn clamp_gain(x: i32, limit: i32) -> i32 {
    if x > limit {
        limit
    } else {
        x
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_ai_coverage_only_test() {
        let _ = clamp_gain(10, 5);
        let _ = clamp_gain(3, 5);
    }
}
"#;
    fs::write(repo.join("src/lib.rs"), weak_src)?;

    let slot_mgr = SlotManager::new(&state)?;
    let slot = slot_mgr.provision_slot("slot-mut", &repo)?;
    let test_cmd = vec!["cargo".to_string(), "test".to_string(), "--quiet".to_string()];

    // 1. Tier B+ Diff-Scoped Mutation Test on changed line 2 (`if x > limit`) EXPOSES the weak test!
    let weak_mut = run_diff_scoped_mutation_test(
        &slot,
        "src/lib.rs",
        &[2],
        &test_cmd,
        5,
        SandboxMode::TransactionalAirlock,
        true,
    )
    .await?;
    assert_eq!(weak_mut.mutants_tested, 1);
    assert_eq!(weak_mut.survived, 1, "weak AI test MUST let operator mutant survive");
    assert_eq!(weak_mut.score_bps, 0);

    let stage = StageContract {
        stage_id: "stage.gain_dsp".into(),
        wave_index: 0,
        crate_name: "gain_dsp".into(),
        objective: "implement clamp_gain".into(),
        frame: FrameSpec::new(
            vec!["src".into()],
            vec!["src".into()],
            vec!["Cargo.lock".into()],
            vec![DEFAULT_HELD_OUT_PREFIX.into()],
        )?,
        assume_guarantee: AssumeGuarantee {
            assumes: vec![],
            guarantees: vec!["clamp_gain bounds values to <= limit".into()],
        },
        obligations: vec![ObligationIR {
            obligation_id: "OBL-CLAMP".into(),
            description: "clamp_gain enforces upper bound".into(),
            oracle_id: "orc-pub".into(),
            required: true,
        }],
        oracles: vec![OracleSpec {
            oracle_id: "orc-pub".into(),
            command: test_cmd.clone(),
            timeout_secs: 60,
            is_held_out: false,
        }],
        tier: AssuranceTier::Tier2Standard,
    };

    let pub_pass = OracleEvidence {
        oracle_id: "orc-pub".into(),
        command: test_cmd.clone(),
        is_held_out: false,
        exit_code: 0,
        passed: true,
        duration_ms: 100,
        stdout_sha256: sha256_str("ok"),
        stderr_sha256: sha256_str(""),
        stdout_excerpt: "ok".into(),
        stderr_excerpt: String::new(),
    };
    let probe = probe_advanced_oracle_tools();

    // Admission Gate MUST reject because Tier B+ mutant survived!
    let link_weak = mint_in_toto_link(
        "stage:gain_dsp".into(),
        "run-mut".into(),
        "task-mut".into(),
        &stage,
        "c-hash".into(),
        "base-sha".into(),
        "prod-sha".into(),
        false,
        std::slice::from_ref(&pub_pass),
        Some(weak_mut),
        0,
        probe.downgrade_label.clone(),
    );
    assert_eq!(link_weak.verdict, AdmissionVerdict::RejectedMutationSurvived);

    // Held-Out Oracle failure MUST reject with RejectedHeldOutFailed even when P_pub passed!
    let held_fail = OracleEvidence {
        oracle_id: "orc-held".into(),
        command: vec!["held-out-check".into()],
        is_held_out: true,
        exit_code: 1,
        passed: false,
        duration_ms: 15,
        stdout_sha256: sha256_str(""),
        stderr_sha256: sha256_str("assertion failed"),
        stdout_excerpt: String::new(),
        stderr_excerpt: "assertion failed".into(),
    };
    let link_held_fail = mint_in_toto_link(
        "stage:gain_dsp".into(),
        "run-mut".into(),
        "task-mut".into(),
        &stage,
        "c-hash".into(),
        "base-sha".into(),
        "prod-sha".into(),
        false,
        &[pub_pass.clone(), held_fail],
        None,
        0,
        probe.downgrade_label.clone(),
    );
    assert_eq!(link_held_fail.verdict, AdmissionVerdict::RejectedHeldOutFailed);

    // 2. Strengthen the test with real assertions -> Tier B+ mutant is KILLED (100% score) -> ADMITTED!
    let strong_src = r#"pub fn clamp_gain(x: i32, limit: i32) -> i32 {
    if x > limit {
        limit
    } else {
        x
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strong_behavioral_test() {
        assert_eq!(clamp_gain(10, 5), 5);
        assert_eq!(clamp_gain(3, 5), 3);
        assert_eq!(clamp_gain(5, 5), 5);
    }
}
"#;
    fs::write(slot.slot_root.join("src/lib.rs"), strong_src)?;
    let strong_mut = run_diff_scoped_mutation_test(
        &slot,
        "src/lib.rs",
        &[2],
        &test_cmd,
        5,
        SandboxMode::TransactionalAirlock,
        true,
    )
    .await?;
    assert_eq!(strong_mut.mutants_tested, 1);
    assert_eq!(strong_mut.killed, 1);
    assert_eq!(strong_mut.survived, 0);
    assert_eq!(strong_mut.score_bps, 10_000);

    let link_strong = mint_in_toto_link(
        "stage:gain_dsp".into(),
        "run-mut".into(),
        "task-mut".into(),
        &stage,
        "c-hash".into(),
        "base-sha".into(),
        "prod-sha".into(),
        false,
        &[pub_pass],
        Some(strong_mut),
        0,
        probe.downgrade_label,
    );
    assert_eq!(link_strong.verdict, AdmissionVerdict::Admitted);
    Ok(())
}

#[test]
fn m2_gate_4_in_toto_supply_chain_verification_under_50ms_and_tamper_rejection() -> OrcaResult<()> {
    let stage = StageContract {
        stage_id: "stage.demo".into(),
        wave_index: 0,
        crate_name: "demo".into(),
        objective: "demo".into(),
        frame: FrameSpec::new(
            vec!["src".into()],
            vec!["src".into()],
            vec!["Cargo.lock".into()],
            vec![DEFAULT_HELD_OUT_PREFIX.into()],
        )?,
        assume_guarantee: AssumeGuarantee {
            assumes: vec![],
            guarantees: vec!["ok".into()],
        },
        obligations: vec![ObligationIR {
            obligation_id: "OBL-1".into(),
            description: "check".into(),
            oracle_id: "orc-1".into(),
            required: true,
        }],
        oracles: vec![OracleSpec {
            oracle_id: "orc-1".into(),
            command: vec!["true".into()],
            timeout_secs: 10,
            is_held_out: false,
        }],
        tier: AssuranceTier::Tier1Fast,
    };
    let ev = OracleEvidence {
        oracle_id: "orc-1".into(),
        command: vec!["true".into()],
        is_held_out: false,
        exit_code: 0,
        passed: true,
        duration_ms: 1,
        stdout_sha256: sha256_str(""),
        stderr_sha256: sha256_str(""),
        stdout_excerpt: String::new(),
        stderr_excerpt: String::new(),
    };

    let l0 = mint_in_toto_link(
        "wave-0:interface".into(),
        "run-chain".into(),
        "t0".into(),
        &stage,
        "chash".into(),
        "sha-base".into(),
        "sha-w0".into(),
        true,
        std::slice::from_ref(&ev),
        None,
        0,
        None,
    );
    let l1 = mint_in_toto_link(
        "wave-1:backend".into(),
        "run-chain".into(),
        "t1".into(),
        &stage,
        "chash".into(),
        "sha-w0".into(),
        "sha-w1".into(),
        false,
        std::slice::from_ref(&ev),
        None,
        0,
        None,
    );
    let l2 = mint_in_toto_link(
        "wave-2:integrate".into(),
        "run-chain".into(),
        "t2".into(),
        &stage,
        "chash".into(),
        "sha-w1".into(),
        "sha-final".into(),
        false,
        std::slice::from_ref(&ev),
        None,
        0,
        None,
    );

    let chain = vec![l0.clone(), l1.clone(), l2.clone()];
    let t0 = Instant::now();
    verify_in_toto_chain(&chain, "sha-base", "sha-final")?;
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 50,
        "in-toto chain verification exceeded 50ms SLO: {elapsed_ms}ms"
    );

    // Attack 1: Broken materials -> products link.
    let mut broken = chain.clone();
    broken[1].materials_tree_sha = "sha-forged".into();
    broken[1].link_digest = broken[1].compute_digest();
    assert!(verify_in_toto_chain(&broken, "sha-base", "sha-final").is_err());

    // Attack 2: Tampered digest without re-signing.
    let mut tampered = chain.clone();
    tampered[2].early_cutoff_eligible = false;
    assert!(verify_in_toto_chain(&tampered, "sha-base", "sha-final").is_err());

    // Attack 3: Stale obligation evidence (`fresh_for_tree != products_tree_sha`).
    let mut stale = chain;
    stale[1].obligation_matrix[0].fresh_for_tree = "sha-old".into();
    stale[1].link_digest = stale[1].compute_digest();
    assert!(verify_in_toto_chain(&stale, "sha-base", "sha-final").is_err());

    // Reducer MUST block shipping (`BlockedReceiptChain`) when chain is invalid!
    let blocked_report = reduce_audit_verdicts(
        "run-chain",
        1,
        &[],
        &[],
        &stale,
        Some("sha-base"),
        Some("sha-final"),
        &TopologyPolicy::default(),
    );
    assert_eq!(blocked_report.verdict, ShipVerdict::BlockedReceiptChain);
    assert!(!blocked_report.in_toto_chain_valid);
    Ok(())
}
