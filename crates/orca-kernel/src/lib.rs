pub mod botpacks;
pub mod guards;
pub mod mcp;
pub mod otel;
pub mod skills;
pub mod sync_bots;

pub use botpacks::{
    AxiomVerificationSummary, BotPackManifest, BotPackSummary, BotPackValidationReport,
    DEFAULT_SKILL_ADVISORY_LINES, DEFAULT_SOUL_ADVISORY_LINES, SOUL_ROLE_MARKER_PREFIX,
    SOUL_ROLE_MARKER_SUFFIX, format_role_marker, parse_role_marker_from_soul, validate_bot_packs,
};
pub use guards::{
    ContextualGuard, HumanGateGuard, QualitativeGuard, QuantitativeGuard, QuantitativeUsage,
};
pub use mcp::{
    AdmitInput, CheckpointInput, EditInFrameInput, LensInput, OcapMcpHandler, OcapSocketServer,
    VerifyInput, connect_ocap_client, parse_range_query,
};
pub use otel::{
    OtelTraceWriter, compute_calibration_profile, compute_scorecard, read_otel_spans,
};
pub use skills::{
    SkillTopicInfo, WORKER_SKILL_MD, WORKER_UNIVERSAL_SKILL_DIR_NAME, WORKER_UNIVERSAL_STUB_MD,
    default_worker_skill_dir, get_skill_document, install_worker_skill_stub, list_skill_topics,
};
pub use sync_bots::{
    BotSyncPlanItem, KERNEL_BOT_SKILL_DIR_PREFIX, OrcaBotHomeInfo, SyncBotsOptions, SyncBotsReport,
    default_kernel_packs_dir, default_orca_bots_dir, discover_orca_bot_homes,
    rewrite_skill_frontmatter_name, sync_orca_bots,
};
