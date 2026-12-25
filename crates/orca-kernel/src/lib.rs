pub mod adapter;
pub mod botpacks;
pub mod doctor;
pub mod guards;
pub mod mcp;
pub mod mcp_autodiscover;
pub mod otel;
pub mod policy_cache;
pub mod skills;
pub mod stage_lease;
pub mod sync_bots;

pub use adapter::{
    DEFAULT_ORCA_CLI_TIMEOUT_SECS, ExecutionRuntimeAdapter, ExternalBotInfo, ExternalMcpInfo,
    HumanGateCardReceipt, HumanGateCardRequest, OrcaCliAdapter, RuntimeHealthReport,
    default_orca_user_data_path, resolve_orca_binary,
};
pub use botpacks::{
    AxiomVerificationSummary, BotPackManifest, BotPackSummary, BotPackValidationReport,
    DEFAULT_SKILL_ADVISORY_LINES, DEFAULT_SOUL_ADVISORY_LINES, SOUL_ROLE_MARKER_PREFIX,
    SOUL_ROLE_MARKER_SUFFIX, format_role_marker, parse_role_marker_from_soul, validate_bot_packs,
};
pub use doctor::{
    DoctorCheckResult, DoctorCheckStatus, DoctorOptions, DoctorReport, render_doctor_text,
    run_doctor, run_doctor_with_adapter,
};
pub use guards::{
    ContextualGuard, HumanGateGuard, QualitativeGuard, QuantitativeGuard, QuantitativeUsage,
};
pub use mcp::{
    AdmitInput, CheckpointInput, EditInFrameInput, LensInput, OcapMcpHandler, TextEdit,
    VerifyInput, connect_ocap_duplex_client, connect_ocap_stdio_process, parse_range_query,
    serve_mcp_stdio,
};
pub use mcp_autodiscover::{AutoDiscoverConfig, AutoDiscoverMcpHandler, ResolvedMcpContextKind};
pub use otel::{
    OtelTraceWriter, compute_calibration_profile, compute_scorecard, read_otel_spans,
};
pub use policy_cache::{
    POLICY_BUNDLE_REL_PATHS, POLICY_CACHE_DIR_NAME, PolicyBackupReport, PolicyRestoreReport,
    backup_policy_bundle, default_policy_cache_root, has_policy_shadow_backup,
    repo_policy_cache_dir, repo_policy_cache_key, restore_policy_bundle,
};
pub use skills::{
    SkillTopicInfo, WORKER_SKILL_MD, WORKER_UNIVERSAL_SKILL_DIR_NAME, WORKER_UNIVERSAL_STUB_MD,
    default_worker_skill_dir, get_skill_document, install_worker_skill_stub, list_skill_topics,
};
pub use stage_lease::{
    BindStageLeaseRequest, DEFAULT_STAGE_LEASE_TTL_SECS, bind_stage_lease, find_stage_lease_upward,
    load_and_verify_stage_lease, load_lease_key, load_or_create_lease_key, unbind_stage_lease,
};
pub use sync_bots::{
    BotSyncPlanItem, KERNEL_BOT_SKILL_DIR_PREFIX, OrcaBotHomeInfo, SyncBotsOptions, SyncBotsReport,
    default_kernel_packs_dir, default_orca_bots_dir, discover_orca_bot_homes,
    rewrite_skill_frontmatter_name, sync_orca_bots,
};
