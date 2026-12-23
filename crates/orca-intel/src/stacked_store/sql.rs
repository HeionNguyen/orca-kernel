use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use orca_types::{
    CoverageGap, CrateFingerprint, NodeClass, NodeSubkind, OrcaError, OrcaResult, ProvenanceTier,
    SymbolEdge, SymbolNode, Visibility, WildcardMatchSite,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

const FACT_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS indexed_files (
    rel_path       TEXT PRIMARY KEY,
    crate_name     TEXT NOT NULL,
    file_blob_sha  TEXT NOT NULL,
    deleted        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS nodes (
    symbol_id      TEXT PRIMARY KEY,
    crate_name     TEXT NOT NULL,
    rel_path       TEXT NOT NULL,
    file_blob_sha  TEXT NOT NULL,
    node_class     TEXT NOT NULL,
    node_subkind   TEXT NOT NULL,
    name           TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    short_qual     TEXT NOT NULL,
    parent_id      TEXT,
    visibility     TEXT NOT NULL,
    signature      TEXT NOT NULL,
    interface_sha  TEXT NOT NULL,
    body_sha       TEXT NOT NULL,
    start_line     INTEGER NOT NULL,
    end_line       INTEGER NOT NULL,
    provenance     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS edges (
    src_id         TEXT NOT NULL,
    dst_id         TEXT NOT NULL,
    edge_kind      TEXT NOT NULL,
    call_site_line INTEGER NOT NULL,
    provenance     TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_id, edge_kind, call_site_line)
);

CREATE TABLE IF NOT EXISTS crate_fingerprints (
    crate_name        TEXT PRIMARY KEY,
    public_api_hash   TEXT NOT NULL,
    private_impl_hash TEXT NOT NULL,
    manifest_hash     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wildcard_matches (
    rel_path       TEXT NOT NULL,
    line           INTEGER NOT NULL,
    enclosing      TEXT NOT NULL,
    snippet        TEXT NOT NULL,
    PRIMARY KEY (rel_path, line, enclosing)
);

CREATE TABLE IF NOT EXISTS coverage_gaps (
    rel_path       TEXT NOT NULL,
    line           INTEGER NOT NULL,
    reason         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name);
CREATE INDEX IF NOT EXISTS idx_nodes_qual ON nodes(qualified_name);
CREATE INDEX IF NOT EXISTS idx_nodes_short_qual ON nodes(short_qual);
CREATE INDEX IF NOT EXISTS idx_nodes_file ON nodes(rel_path, start_line);
CREATE INDEX IF NOT EXISTS idx_nodes_crate_vis ON nodes(crate_name, visibility);
CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(parent_id);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_id, edge_kind);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_id, edge_kind);
"#;

macro_rules! node_select {
    ($clause:literal) => {
        concat!(
            "SELECT symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind, ",
            "name, qualified_name, parent_id, visibility, signature, interface_sha, body_sha, ",
            "start_line, end_line, provenance FROM nodes ",
            $clause
        )
    };
}

pub(super) fn open_sqlite_db(path: &Path) -> OrcaResult<Connection> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path).map_err(map_sql_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(map_sql_err)?;
    conn.execute_batch(FACT_SCHEMA_SQL).map_err(map_sql_err)?;
    Ok(conn)
}

pub(super) fn insert_nodes_tx(tx: &Transaction<'_>, nodes: &[SymbolNode]) -> OrcaResult<()> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT OR REPLACE INTO nodes(
                symbol_id, crate_name, rel_path, file_blob_sha, node_class, node_subkind,
                name, qualified_name, short_qual, parent_id, visibility, signature, interface_sha, body_sha,
                start_line, end_line, provenance
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )
        .map_err(map_sql_err)?;
    for n in nodes {
        let short_qual = short_qualified_name(&n.qualified_name);
        stmt.execute(params![
            n.symbol_id,
            n.crate_name,
            n.rel_path,
            n.file_blob_sha,
            n.node_class.as_str(),
            n.node_subkind.as_str(),
            n.name,
            n.qualified_name,
            short_qual,
            n.parent_id,
            n.visibility.as_str(),
            n.signature,
            n.interface_sha,
            n.body_sha,
            i64::from(n.start_line),
            i64::from(n.end_line),
            n.provenance.as_str()
        ])
        .map_err(map_sql_err)?;
    }
    Ok(())
}

pub(super) fn insert_edges_tx(tx: &Transaction<'_>, edges: &[SymbolEdge]) -> OrcaResult<()> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO edges(src_id, dst_id, edge_kind, call_site_line, provenance)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .map_err(map_sql_err)?;
    for e in edges {
        stmt.execute(params![
            e.src_id,
            e.dst_id,
            e.edge_kind.as_str(),
            i64::from(e.call_site_line),
            e.provenance.as_str()
        ])
        .map_err(map_sql_err)?;
    }
    Ok(())
}

/// Inserts fingerprints, wildcard match sites, and coverage gaps shared by base & overlay indexing.
pub(super) fn insert_aux_facts_tx(
    tx: &Transaction<'_>,
    fingerprints: &BTreeMap<String, CrateFingerprint>,
    wildcards: &[WildcardMatchSite],
    gaps: &[CoverageGap],
) -> OrcaResult<()> {
    for fp in fingerprints.values() {
        tx.execute(
            "INSERT OR REPLACE INTO crate_fingerprints(crate_name, public_api_hash, private_impl_hash, manifest_hash)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                fp.crate_name,
                fp.public_api_hash,
                fp.private_impl_hash,
                fp.manifest_hash
            ],
        )
        .map_err(map_sql_err)?;
    }
    for wm in wildcards {
        tx.execute(
            "INSERT OR IGNORE INTO wildcard_matches(rel_path, line, enclosing, snippet)
             VALUES (?1, ?2, ?3, ?4)",
            params![wm.rel_path, i64::from(wm.line), wm.enclosing, wm.snippet],
        )
        .map_err(map_sql_err)?;
    }
    for gap in gaps {
        tx.execute(
            "INSERT INTO coverage_gaps(rel_path, line, reason) VALUES (?1, ?2, ?3)",
            params![gap.rel_path, i64::from(gap.line), gap.reason],
        )
        .map_err(map_sql_err)?;
    }
    Ok(())
}

pub(super) fn query_nodes_by_str(
    conn: &Connection,
    query: &str,
    limit: usize,
) -> OrcaResult<Vec<SymbolNode>> {
    let lim = i64::try_from(limit).unwrap_or(50);
    // Strict O(log N) B-Tree indexed lookup tiers (eliminating full-table `%` LIKE scan!).
    let indexed_sqls = if query.contains("::") {
        [
            node_select!("WHERE symbol_id = ?1 LIMIT ?2"),
            node_select!("WHERE qualified_name = ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2"),
            node_select!("WHERE short_qual = ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2"),
        ]
    } else {
        [
            node_select!("WHERE name = ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2"),
            node_select!("WHERE symbol_id = ?1 LIMIT ?2"),
            node_select!("WHERE qualified_name = ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2"),
        ]
    };

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for sql in indexed_sqls {
        let mut stmt = conn.prepare_cached(sql).map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![query, lim], parse_symbol_row)
            .map_err(map_sql_err)?;
        for r in rows {
            let node = r.map_err(map_sql_err)?;
            if seen.insert(node.symbol_id.clone()) {
                out.push(node);
                if out.len() >= limit {
                    return Ok(out);
                }
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    // Fallback suffix match ONLY if all O(log N) exact indexed tiers returned 0 rows.
    if query.contains("::") {
        let suffix_pat = format!("%::{query}");
        let mut stmt = conn
            .prepare_cached(node_select!(
                "WHERE qualified_name LIKE ?1 ORDER BY rel_path ASC, start_line ASC LIMIT ?2"
            ))
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![suffix_pat, lim], parse_symbol_row)
            .map_err(map_sql_err)?;
        for r in rows {
            out.push(r.map_err(map_sql_err)?);
        }
    }
    Ok(out)
}

pub(super) fn query_nodes_for_file(conn: &Connection, rel_path: &str) -> OrcaResult<Vec<SymbolNode>> {
    let mut stmt = conn
        .prepare_cached(node_select!("WHERE rel_path = ?1 ORDER BY start_line ASC"))
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![rel_path], parse_symbol_row)
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

pub(super) fn query_public_nodes_for_crate(
    conn: &Connection,
    crate_name: &str,
) -> OrcaResult<Vec<SymbolNode>> {
    let mut stmt = conn
        .prepare_cached(node_select!(
            "WHERE crate_name = ?1 AND visibility = 'pub' ORDER BY rel_path ASC, start_line ASC"
        ))
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![crate_name], parse_symbol_row)
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

pub(super) fn query_all_nodes(conn: &Connection) -> OrcaResult<Vec<SymbolNode>> {
    let mut stmt = conn.prepare_cached(node_select!("")).map_err(map_sql_err)?;
    let rows = stmt.query_map([], parse_symbol_row).map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

pub(super) fn query_node_by_id(
    conn: &Connection,
    symbol_id: &str,
) -> OrcaResult<Option<SymbolNode>> {
    conn.query_row(
        node_select!("WHERE symbol_id = ?1"),
        params![symbol_id],
        parse_symbol_row,
    )
    .optional()
    .map_err(map_sql_err)
}

pub(super) fn query_incoming_calls(
    conn: &Connection,
    dst_id: &str,
) -> OrcaResult<Vec<(String, u32, ProvenanceTier)>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT src_id, call_site_line, provenance FROM edges
             WHERE dst_id = ?1 AND edge_kind = 'CALLS'
             ORDER BY call_site_line ASC",
        )
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map(params![dst_id], |r| {
            let src: String = r.get(0)?;
            let line: i64 = r.get(1)?;
            let prov: String = r.get(2)?;
            Ok((
                src,
                u32::try_from(line).unwrap_or(1),
                str_to_provenance(&prov),
            ))
        })
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

pub(super) fn query_crate_fingerprint(
    conn: &Connection,
    crate_name: &str,
) -> OrcaResult<Option<CrateFingerprint>> {
    conn.query_row(
        "SELECT crate_name, public_api_hash, private_impl_hash, manifest_hash
         FROM crate_fingerprints WHERE crate_name = ?1",
        params![crate_name],
        |r| {
            Ok(CrateFingerprint {
                crate_name: r.get(0)?,
                public_api_hash: r.get(1)?,
                private_impl_hash: r.get(2)?,
                manifest_hash: r.get(3)?,
            })
        },
    )
    .optional()
    .map_err(map_sql_err)
}

pub(super) fn query_wildcards(conn: &Connection) -> OrcaResult<Vec<WildcardMatchSite>> {
    let mut stmt = conn
        .prepare_cached("SELECT rel_path, line, enclosing, snippet FROM wildcard_matches")
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(WildcardMatchSite {
                rel_path: r.get(0)?,
                line: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(1),
                enclosing: r.get(2)?,
                snippet: r.get(3)?,
            })
        })
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

pub(super) fn query_all_gaps(conn: &Connection) -> OrcaResult<Vec<CoverageGap>> {
    let mut stmt = conn
        .prepare_cached("SELECT rel_path, line, reason FROM coverage_gaps")
        .map_err(map_sql_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok(CoverageGap {
                rel_path: r.get(0)?,
                line: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                reason: r.get(2)?,
            })
        })
        .map_err(map_sql_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(map_sql_err)?);
    }
    Ok(out)
}

pub(super) fn map_sql_err(err: rusqlite::Error) -> OrcaError {
    OrcaError::Ledger(err.to_string())
}

fn short_qualified_name(qualified: &str) -> String {
    let mut parts = qualified.rsplit("::");
    match (parts.next(), parts.next()) {
        (Some(last), Some(prev)) => format!("{prev}::{last}"),
        (Some(last), None) => last.to_string(),
        _ => qualified.to_string(),
    }
}

fn parse_symbol_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SymbolNode> {
    let class_str: String = r.get(4)?;
    let subkind_str: String = r.get(5)?;
    let vis_str: String = r.get(9)?;
    let prov_str: String = r.get(15)?;
    Ok(SymbolNode {
        symbol_id: r.get(0)?,
        crate_name: r.get(1)?,
        rel_path: r.get(2)?,
        file_blob_sha: r.get(3)?,
        node_class: str_to_node_class(&class_str),
        node_subkind: str_to_node_subkind(&subkind_str),
        name: r.get(6)?,
        qualified_name: r.get(7)?,
        parent_id: r.get(8)?,
        visibility: str_to_visibility(&vis_str),
        signature: r.get(10)?,
        interface_sha: r.get(11)?,
        body_sha: r.get(12)?,
        start_line: u32::try_from(r.get::<_, i64>(13)?).unwrap_or(1),
        end_line: u32::try_from(r.get::<_, i64>(14)?).unwrap_or(1),
        provenance: str_to_provenance(&prov_str),
    })
}

fn str_to_node_class(s: &str) -> NodeClass {
    match s {
        "crate" => NodeClass::Crate,
        "module" => NodeClass::Module,
        "type" => NodeClass::Type,
        "trait" => NodeClass::Trait,
        "impl" => NodeClass::Impl,
        "const" => NodeClass::Const,
        "macro" => NodeClass::Macro,
        "test" => NodeClass::Test,
        _ => NodeClass::Callable,
    }
}

fn str_to_node_subkind(s: &str) -> NodeSubkind {
    match s {
        "module" => NodeSubkind::Module,
        "struct" => NodeSubkind::Struct,
        "enum" => NodeSubkind::Enum,
        "enum_variant" => NodeSubkind::EnumVariant,
        "trait" => NodeSubkind::Trait,
        "type_alias" => NodeSubkind::TypeAlias,
        "inherent_impl" => NodeSubkind::InherentImpl,
        "trait_impl" => NodeSubkind::TraitImpl,
        "inherent_method" => NodeSubkind::InherentMethod,
        "trait_method" => NodeSubkind::TraitMethod,
        "assoc_type" => NodeSubkind::AssocType,
        "const" => NodeSubkind::Const,
        "static" => NodeSubkind::Static,
        "macro_rules" => NodeSubkind::MacroRules,
        "unit_test" => NodeSubkind::UnitTest,
        _ => NodeSubkind::FreeFn,
    }
}

fn str_to_visibility(s: &str) -> Visibility {
    match s {
        "pub" => Visibility::Pub,
        "pub(crate)" => Visibility::PubCrate,
        _ => Visibility::Private,
    }
}

fn str_to_provenance(s: &str) -> ProvenanceTier {
    match s {
        "scip" => ProvenanceTier::Scip,
        "rustdoc" => ProvenanceTier::Rustdoc,
        "stack_graph" => ProvenanceTier::StackGraph,
        _ => ProvenanceTier::Cst,
    }
}
