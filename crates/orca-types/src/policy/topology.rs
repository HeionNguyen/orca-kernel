use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::capability::DEFAULT_HELD_OUT_PREFIX;
use crate::policy::matcher::glob_match;

/// Declarative mapping rule classifying workspace crates/paths into `(tier_tag, owner_role)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TopologyRule {
    /// Glob patterns matched against the crate/package name (e.g. `"*-ui"`, `"*-protocol"`).
    #[serde(default)]
    pub crate_patterns: Vec<String>,
    /// Glob patterns matched against workspace-relative paths (e.g. `"crates/*-ui/**"`).
    #[serde(default)]
    pub path_patterns: Vec<String>,
    /// Architectural tier label assigned to matching units (e.g. `"ui"`, `"shared"`, `"api"`).
    pub tier_tag: String,
    /// Domain owner role assigned to matching units (e.g. `"frontend"`, `"core"`, `"team-api"`).
    pub owner_role: String,
    /// Optional provenance anchor (e.g. `"AGENTS.md#section-1"`, `"Cargo.toml"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
}

/// Repo-specific domain topology policy (replaces hardcoded crate/path suffixes in kernel code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TopologyPolicy {
    /// Fallback tier when no `rules` match.
    #[serde(default = "default_tier_tag")]
    pub default_tier: String,
    /// Fallback owner role when no `rules` match.
    #[serde(default = "default_owner_role")]
    pub default_owner: String,
    /// Ordered classification rules (first match wins).
    #[serde(default)]
    pub rules: Vec<TopologyRule>,
    /// Relative path prefixes reserved for held-out verification oracles (hidden from mutators).
    #[serde(default = "default_held_out_prefixes")]
    pub held_out_prefixes: Vec<String>,
}

impl Default for TopologyPolicy {
    fn default() -> Self {
        Self {
            default_tier: default_tier_tag(),
            default_owner: default_owner_role(),
            rules: Vec::new(),
            held_out_prefixes: default_held_out_prefixes(),
        }
    }
}

impl TopologyPolicy {
    /// Evaluates declarative topology rules in order and returns `(tier_tag, owner_role)`.
    pub fn classify(&self, crate_name: &str, rel_path: &str) -> (String, String) {
        for rule in &self.rules {
            let crate_hit = rule
                .crate_patterns
                .iter()
                .any(|pat| glob_match(pat, crate_name));
            let path_hit = rule
                .path_patterns
                .iter()
                .any(|pat| glob_match(pat, rel_path));
            if crate_hit || path_hit {
                return (rule.tier_tag.clone(), rule.owner_role.clone());
            }
        }
        (self.default_tier.clone(), self.default_owner.clone())
    }
}

fn default_tier_tag() -> String {
    "domain".to_string()
}

fn default_owner_role() -> String {
    "domain".to_string()
}

fn default_held_out_prefixes() -> Vec<String> {
    vec![DEFAULT_HELD_OUT_PREFIX.to_string()]
}
