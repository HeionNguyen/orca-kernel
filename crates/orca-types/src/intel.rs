use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// High-level semantic code entity classification (`S-Glean` unified schema).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeClass {
    Crate,
    Module,
    Type,
    Trait,
    Impl,
    Callable,
    Const,
    Macro,
    Test,
}

impl NodeClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Crate => "crate",
            Self::Module => "module",
            Self::Type => "type",
            Self::Trait => "trait",
            Self::Impl => "impl",
            Self::Callable => "callable",
            Self::Const => "const",
            Self::Macro => "macro",
            Self::Test => "test",
        }
    }
}

/// Fine-grained Rust syntax/semantic subkind eliminating the legacy `fn` vs `method` mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeSubkind {
    Module,
    Struct,
    Enum,
    EnumVariant,
    Trait,
    TypeAlias,
    InherentImpl,
    TraitImpl,
    FreeFn,
    InherentMethod,
    TraitMethod,
    AssocType,
    Const,
    Static,
    MacroRules,
    UnitTest,
}

impl NodeSubkind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::EnumVariant => "enum_variant",
            Self::Trait => "trait",
            Self::TypeAlias => "type_alias",
            Self::InherentImpl => "inherent_impl",
            Self::TraitImpl => "trait_impl",
            Self::FreeFn => "free_fn",
            Self::InherentMethod => "inherent_method",
            Self::TraitMethod => "trait_method",
            Self::AssocType => "assoc_type",
            Self::Const => "const",
            Self::Static => "static",
            Self::MacroRules => "macro_rules",
            Self::UnitTest => "unit_test",
        }
    }
}

/// Rust visibility tier used for `.mli` public-interface projection and Salsa Early Cutoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Pub,
    PubCrate,
    Private,
}

impl Visibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pub => "pub",
            Self::PubCrate => "pub(crate)",
            Self::Private => "private",
        }
    }
}

/// Fact freshness / provenance tier for Incremental Code Intelligence (`S-Glean`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceTier {
    /// Compiler-resolved SCIP Protobuf (`rust-analyzer scip`).
    Scip,
    /// Compiler-verified Public API (`rustdoc --output-format json`).
    Rustdoc,
    /// File-incremental cross-file Stack-Graph name resolution.
    StackGraph,
    /// Lossless Rust 2024 CST (`ra_ap_syntax`).
    Cst,
}

impl ProvenanceTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scip => "scip",
            Self::Rustdoc => "rustdoc",
            Self::StackGraph => "stack_graph",
            Self::Cst => "cst",
        }
    }
}

/// Typed directed graph relation between canonical symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Contains,
    Implements,
    Calls,
    ReferencesType,
    ReadsField,
    WritesField,
    Reexports,
    MatchesEnum,
    Tests,
}

impl EdgeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contains => "CONTAINS",
            Self::Implements => "IMPLEMENTS",
            Self::Calls => "CALLS",
            Self::ReferencesType => "REFERENCES_TYPE",
            Self::ReadsField => "READS_FIELD",
            Self::WritesField => "WRITES_FIELD",
            Self::Reexports => "REEXPORTS",
            Self::MatchesEnum => "MATCHES_ENUM",
            Self::Tests => "TESTS",
        }
    }
}

/// Unified canonical semantic node stored in `S-Glean` (`base.facts.db` + `overlay.<slot>.db`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SymbolNode {
    pub symbol_id: String,
    pub crate_name: String,
    pub rel_path: String,
    pub file_blob_sha: String,
    pub node_class: NodeClass,
    pub node_subkind: NodeSubkind,
    pub name: String,
    pub qualified_name: String,
    pub parent_id: Option<String>,
    pub visibility: Visibility,
    pub signature: String,
    pub interface_sha: String,
    pub body_sha: String,
    pub start_line: u32,
    pub end_line: u32,
    pub provenance: ProvenanceTier,
}

/// Directed typed edge in `S-Glean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SymbolEdge {
    pub src_id: String,
    pub dst_id: String,
    pub edge_kind: EdgeKind,
    pub call_site_line: u32,
    pub provenance: ProvenanceTier,
}

/// Explicit uncertainty / unexpanded syntax disclosure (never silently returns empty results).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CoverageGap {
    pub rel_path: String,
    pub line: u32,
    pub reason: String,
}

/// Inline-enriched query hit (`±N` source lines included directly to eliminate extra `read_file` turns).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InlineHit {
    pub symbol_id: String,
    pub rel_path: String,
    pub line: u32,
    pub enclosing: String,
    pub provenance: ProvenanceTier,
    pub snippet: String,
}

/// Single line inside a Hierarchical Thin Slice (`PLDI 2007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SliceLine {
    pub line_no: u32,
    pub text: String,
    pub reason: String,
}

/// Output of the Hierarchical Thin Slicer for a target callable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ThinSliceResult {
    pub symbol_id: String,
    pub qualified_name: String,
    pub rel_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub depth: u32,
    pub total_body_lines: u32,
    pub slice_lines: Vec<SliceLine>,
    pub referenced_callees: Vec<String>,
}

/// Classification of public API changes between Base and Overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiChangeKind {
    Added,
    Removed,
    SignatureChanged,
    EnumVariantAdded,
    EnumVariantRemoved,
}

/// Single machine-readable public API change in a `SemanticDiffSketch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PublicApiChange {
    pub crate_name: String,
    pub qualified_name: String,
    pub rel_path: String,
    pub change: ApiChangeKind,
    pub breaking: bool,
    pub before_signature: Option<String>,
    pub after_signature: Option<String>,
}

/// Wildcard match arm site (`_ =>`) potentially affected by enum variant evolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WildcardMatchSite {
    pub rel_path: String,
    pub line: u32,
    pub enclosing: String,
    pub snippet: String,
}

/// Directed downstream impact of a changed symbol across the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DirectedImpactEntry {
    pub changed_symbol: String,
    pub direct_callers: Vec<InlineHit>,
    pub wildcard_match_sites: Vec<WildcardMatchSite>,
}

/// Glean-style machine-readable Semantic Diff Sketch (`orca.diff-sketch/v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SemanticDiffSketch {
    pub schema: String,
    pub base_sha: String,
    pub head_sha: String,
    pub provenance_tiers: Vec<ProvenanceTier>,
    pub touched_files: Vec<String>,
    pub early_cutoff_crates: Vec<String>,
    pub invalidated_crates: Vec<String>,
    pub public_api_changes: Vec<PublicApiChange>,
    pub directed_impact: Vec<DirectedImpactEntry>,
    pub coverage_gaps: Vec<CoverageGap>,
}

/// Legacy M0 compatibility alias retained for clean cross-crate API continuity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CanonicalSymbol {
    pub symbol_id: String,
    pub crate_name: String,
    pub path: String,
    pub class: NodeClass,
    pub signature: String,
    pub file_rel: String,
    pub start_line: u32,
    pub end_line: u32,
    pub provenance: ProvenanceTier,
}

/// Compact token-budgeted diff summary passed between waves instead of raw full-file dumps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiffSketch {
    pub crate_name: String,
    pub files_touched: Vec<String>,
    pub public_symbols_changed: Vec<String>,
    pub lines_added: u32,
    pub lines_removed: u32,
    pub candidate_tree_hash: String,
}

/// Salsa-style Early-Cutoff fingerprint separating public API surface (`interface_sha`) from private body hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CrateFingerprint {
    pub crate_name: String,
    pub public_api_hash: String,
    pub private_impl_hash: String,
    pub manifest_hash: String,
}

/// Single Cargo workspace member node in the workspace dependency DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkspaceCrateNode {
    pub name: String,
    pub manifest_rel: String,
    pub root_rel: String,
    pub internal_deps: Vec<String>,
    /// Non-dev external crates declared in this member's `Cargo.toml` (for DAG boundary verification).
    #[serde(default)]
    pub external_deps: Vec<String>,
    /// True if this crate defines at least one `bin` target (`src/main.rs` or `[[bin]]`).
    #[serde(default)]
    pub has_bin_target: bool,
    /// True if this crate defines a `lib` or `proc-macro` target.
    #[serde(default)]
    pub has_lib_target: bool,
    pub topo_tier: u32,
}

/// Immutable snapshot of a Cargo workspace dependency DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkspaceDagSnapshot {
    pub workspace_root: String,
    pub nodes: Vec<WorkspaceCrateNode>,
    pub waves: Vec<Vec<String>>,
}
