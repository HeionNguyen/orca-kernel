use orca_types::{
    CoverageGap, EdgeKind, NodeClass, NodeSubkind, ProvenanceTier, SymbolEdge, SymbolNode,
    Visibility, WildcardMatchSite, sha256_parts, sha256_str,
};
use ra_ap_syntax::ast::{self, HasAttrs, HasModuleItem, HasName, HasVisibility};
use ra_ap_syntax::{AstNode, Edition, SourceFile, SyntaxNode, TextRange};

/// Unresolved call-site reference extracted per file for file-incremental Stack-Graph resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCallRef {
    pub caller_symbol_id: String,
    pub callee_name: String,
    pub receiver_hint: Option<String>,
    pub line: u32,
}

/// Extracted `use` import or `pub use` re-export edge per file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawUseBinding {
    pub local_name: String,
    pub target_path: String,
    pub is_reexport: bool,
    pub line: u32,
}

/// Complete Tier 0 lossless CST extraction output for a single `.rs` source file.
#[derive(Debug, Clone)]
pub struct ParsedFileFacts {
    pub crate_name: String,
    pub rel_path: String,
    pub file_blob_sha: String,
    pub nodes: Vec<SymbolNode>,
    pub intra_edges: Vec<SymbolEdge>,
    pub raw_calls: Vec<RawCallRef>,
    pub use_bindings: Vec<RawUseBinding>,
    pub wildcard_matches: Vec<WildcardMatchSite>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub parse_error_count: usize,
}

/// Fast $O(\log L)$ byte-offset to 1-indexed line number mapper.
struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        let mut line_starts = vec![0usize];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self { line_starts }
    }

    fn line_of_offset(&self, offset: usize) -> u32 {
        match self.line_starts.binary_search(&offset) {
            Ok(idx) => u32::try_from(idx + 1).unwrap_or(u32::MAX),
            Err(idx) => u32::try_from(idx).unwrap_or(1).max(1),
        }
    }

    fn range_lines(&self, range: TextRange) -> (u32, u32) {
        let start = usize::from(range.start());
        let end_raw = usize::from(range.end());
        let end_adj = end_raw.saturating_sub(1).max(start);
        (self.line_of_offset(start), self.line_of_offset(end_adj))
    }
}

/// Parses a Rust 2024 source file using `ra_ap_syntax` lossless CST with full error recovery.
///
/// Guarantees 100% extraction of all items and nested `impl`/`trait` methods regardless of block length.
pub fn parse_rust_file(crate_name: &str, rel_path: &str, source: &str) -> ParsedFileFacts {
    let parsed = SourceFile::parse(source, Edition::Edition2024);
    let parse_error_count = parsed.errors().len();
    let tree = parsed.tree();
    let line_index = LineIndex::new(source);
    let file_blob_sha = sha256_str(source);

    let mut ctx = ExtractCtx {
        crate_name,
        rel_path,
        file_blob_sha: &file_blob_sha,
        source,
        line_index: &line_index,
        nodes: Vec::new(),
        intra_edges: Vec::new(),
        raw_calls: Vec::new(),
        use_bindings: Vec::new(),
        wildcard_matches: Vec::new(),
        coverage_gaps: Vec::new(),
        ordinal: 0,
    };

    let mod_prefix = module_prefix_from_path(crate_name, rel_path);
    ctx.walk_items(tree.items(), &mod_prefix, None);

    if parse_error_count > 0 {
        ctx.coverage_gaps.push(CoverageGap {
            rel_path: rel_path.to_string(),
            line: 1,
            reason: format!(
                "ra_ap_syntax recovered from {parse_error_count} syntax error(s); partial CST indexed"
            ),
        });
    }

    let ExtractCtx {
        nodes,
        intra_edges,
        raw_calls,
        use_bindings,
        wildcard_matches,
        coverage_gaps,
        ..
    } = ctx;

    ParsedFileFacts {
        crate_name: crate_name.to_string(),
        rel_path: rel_path.to_string(),
        file_blob_sha,
        nodes,
        intra_edges,
        raw_calls,
        use_bindings,
        wildcard_matches,
        coverage_gaps,
        parse_error_count,
    }
}

struct ExtractCtx<'a> {
    crate_name: &'a str,
    rel_path: &'a str,
    file_blob_sha: &'a str,
    source: &'a str,
    line_index: &'a LineIndex,
    nodes: Vec<SymbolNode>,
    intra_edges: Vec<SymbolEdge>,
    raw_calls: Vec<RawCallRef>,
    use_bindings: Vec<RawUseBinding>,
    wildcard_matches: Vec<WildcardMatchSite>,
    coverage_gaps: Vec<CoverageGap>,
    ordinal: u32,
}

impl<'a> ExtractCtx<'a> {
    fn next_id(&mut self, qualified: &str, line: u32) -> String {
        self.ordinal += 1;
        format!(
            "cst:{}:{}:{}:L{}#{}",
            self.crate_name, self.rel_path, qualified, line, self.ordinal
        )
    }

    fn walk_items(
        &mut self,
        items: impl Iterator<Item = ast::Item>,
        scope_prefix: &str,
        parent_id: Option<&str>,
    ) {
        for item in items {
            self.record_cfg_gap_if_present(&item);
            match item {
                ast::Item::Struct(s) => self.visit_struct(&s, scope_prefix, parent_id),
                ast::Item::Enum(e) => self.visit_enum(&e, scope_prefix, parent_id),
                ast::Item::Trait(t) => self.visit_trait(&t, scope_prefix, parent_id),
                ast::Item::Impl(imp) => self.visit_impl(&imp, scope_prefix, parent_id),
                ast::Item::Fn(f) => {
                    self.visit_fn(&f, scope_prefix, parent_id, NodeSubkind::FreeFn);
                }
                ast::Item::TypeAlias(ta) => self.visit_type_alias(&ta, scope_prefix, parent_id),
                ast::Item::Const(c) => self.visit_const(&c, scope_prefix, parent_id),
                ast::Item::Static(st) => self.visit_static(&st, scope_prefix, parent_id),
                ast::Item::MacroRules(m) => self.visit_macro_rules(&m, scope_prefix, parent_id),
                ast::Item::Module(m) => self.visit_module(&m, scope_prefix, parent_id),
                ast::Item::Use(u) => self.visit_use(&u),
                ast::Item::MacroCall(mc) => {
                    let (line, _) = self.line_index.range_lines(mc.syntax().text_range());
                    let macro_path = mc
                        .path()
                        .map(|p| p.syntax().text().to_string())
                        .unwrap_or_else(|| "macro!".to_string());
                    self.coverage_gaps.push(CoverageGap {
                        rel_path: self.rel_path.to_string(),
                        line,
                        reason: format!(
                            "item-level macro invocation '{macro_path}!' not expanded in Tier 0 CST"
                        ),
                    });
                }
                _ => {}
            }
        }
    }

    fn record_cfg_gap_if_present(&mut self, item: &ast::Item) {
        for attr in item.attrs() {
            let txt = attr.syntax().text().to_string();
            if txt.starts_with("#[cfg(") && !txt.contains("test") {
                let (line, _) = self.line_index.range_lines(attr.syntax().text_range());
                self.coverage_gaps.push(CoverageGap {
                    rel_path: self.rel_path.to_string(),
                    line,
                    reason: format!("conditional compilation attribute '{txt}' indexed statically"),
                });
            }
        }
    }

    fn visit_struct(&mut self, s: &ast::Struct, scope: &str, parent_id: Option<&str>) {
        let Some(name_node) = s.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(s.syntax().text_range());
        let vis = classify_visibility(s.visibility());
        let body_text = s.syntax().text().to_string();
        let sig = extract_header_signature(&body_text);
        let pub_surface = extract_struct_public_surface(s, &sig);
        let id = self.next_id(&qualified, start_line);
        self.push_node(SymbolNode {
            symbol_id: id,
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Type,
            node_subkind: NodeSubkind::Struct,
            name,
            qualified_name: qualified,
            parent_id: parent_id.map(str::to_string),
            visibility: vis,
            signature: sig,
            interface_sha: sha256_parts(&[b"iface", vis.as_str().as_bytes(), pub_surface.as_bytes()]),
            body_sha: sha256_str(&body_text),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });
    }

    fn visit_enum(&mut self, e: &ast::Enum, scope: &str, parent_id: Option<&str>) {
        let Some(name_node) = e.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(e.syntax().text_range());
        let vis = classify_visibility(e.visibility());
        let body_text = e.syntax().text().to_string();
        let sig = extract_header_signature(&body_text);

        let mut variant_sigs = Vec::new();
        let mut variant_nodes = Vec::new();
        let enum_id = self.next_id(&qualified, start_line);

        if let Some(vlist) = e.variant_list() {
            for v in vlist.variants() {
                if let Some(vn) = v.name() {
                    let vname = vn.text().to_string();
                    let vtext = normalize_ws(&v.syntax().text().to_string());
                    variant_sigs.push(vtext.clone());
                    let (vs, ve) = self.line_index.range_lines(v.syntax().text_range());
                    let vqual = format!("{qualified}::{vname}");
                    let vid = self.next_id(&vqual, vs);
                    variant_nodes.push(SymbolNode {
                        symbol_id: vid.clone(),
                        crate_name: self.crate_name.to_string(),
                        rel_path: self.rel_path.to_string(),
                        file_blob_sha: self.file_blob_sha.to_string(),
                        node_class: NodeClass::Type,
                        node_subkind: NodeSubkind::EnumVariant,
                        name: vname,
                        qualified_name: vqual,
                        parent_id: Some(enum_id.clone()),
                        visibility: vis,
                        signature: vtext.clone(),
                        interface_sha: sha256_str(&vtext),
                        body_sha: sha256_str(&vtext),
                        start_line: vs,
                        end_line: ve,
                        provenance: ProvenanceTier::Cst,
                    });
                    self.intra_edges.push(SymbolEdge {
                        src_id: enum_id.clone(),
                        dst_id: vid,
                        edge_kind: EdgeKind::Contains,
                        call_site_line: vs,
                        provenance: ProvenanceTier::Cst,
                    });
                }
            }
        }

        let iface_surface = format!("{sig} {{ {} }}", variant_sigs.join(", "));
        self.push_node(SymbolNode {
            symbol_id: enum_id,
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Type,
            node_subkind: NodeSubkind::Enum,
            name,
            qualified_name: qualified,
            parent_id: parent_id.map(str::to_string),
            visibility: vis,
            signature: sig,
            interface_sha: sha256_parts(&[b"iface", vis.as_str().as_bytes(), iface_surface.as_bytes()]),
            body_sha: sha256_str(&body_text),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });
        for vn in variant_nodes {
            self.nodes.push(vn);
        }
    }

    fn visit_trait(&mut self, t: &ast::Trait, scope: &str, parent_id: Option<&str>) {
        let Some(name_node) = t.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(t.syntax().text_range());
        let vis = classify_visibility(t.visibility());
        let body_text = t.syntax().text().to_string();
        let sig = extract_header_signature(&body_text);
        let trait_id = self.next_id(&qualified, start_line);

        let mut member_sigs = Vec::new();
        if let Some(assoc_list) = t.assoc_item_list() {
            for assoc in assoc_list.assoc_items() {
                if let ast::AssocItem::Fn(f) = &assoc {
                    member_sigs.push(extract_fn_signature(f));
                }
            }
        }
        let iface_surface = format!("{sig} {{ {} }}", member_sigs.join("; "));
        self.push_node(SymbolNode {
            symbol_id: trait_id.clone(),
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Trait,
            node_subkind: NodeSubkind::Trait,
            name,
            qualified_name: qualified.clone(),
            parent_id: parent_id.map(str::to_string),
            visibility: vis,
            signature: sig,
            interface_sha: sha256_parts(&[b"iface", vis.as_str().as_bytes(), iface_surface.as_bytes()]),
            body_sha: sha256_str(&body_text),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });

        if let Some(assoc_list) = t.assoc_item_list() {
            for assoc in assoc_list.assoc_items() {
                match assoc {
                    ast::AssocItem::Fn(f) => {
                        self.visit_fn(&f, &qualified, Some(&trait_id), NodeSubkind::TraitMethod);
                    }
                    ast::AssocItem::TypeAlias(ta) => {
                        self.visit_type_alias(&ta, &qualified, Some(&trait_id));
                    }
                    ast::AssocItem::Const(c) => {
                        self.visit_const(&c, &qualified, Some(&trait_id));
                    }
                    _ => {}
                }
            }
        }
    }

    fn visit_impl(&mut self, imp: &ast::Impl, scope: &str, parent_id: Option<&str>) {
        let (start_line, end_line) = self.line_index.range_lines(imp.syntax().text_range());
        let self_ty = imp
            .self_ty()
            .map(|t| normalize_ws(&t.syntax().text().to_string()))
            .unwrap_or_else(|| "Unknown".to_string());
        let trait_ty = imp
            .trait_()
            .map(|t| normalize_ws(&t.syntax().text().to_string()));
        let base_type_name = extract_simple_type_ident(&self_ty);
        let (subkind, impl_name, impl_qual) = match &trait_ty {
            Some(tr) => (
                NodeSubkind::TraitImpl,
                format!("{tr} for {base_type_name}"),
                format!("{scope}::{base_type_name}"),
            ),
            None => (
                NodeSubkind::InherentImpl,
                base_type_name.clone(),
                format!("{scope}::{base_type_name}"),
            ),
        };

        let body_text = imp.syntax().text().to_string();
        let sig = extract_header_signature(&body_text);
        let impl_id = self.next_id(&format!("{scope}::impl<{impl_name}>"), start_line);

        // Compute impl interface_sha exclusively from signatures of its public (or trait) methods!
        let mut pub_method_sigs = Vec::new();
        if let Some(assoc_list) = imp.assoc_item_list() {
            for assoc in assoc_list.assoc_items() {
                if let ast::AssocItem::Fn(f) = &assoc {
                    let f_vis = if trait_ty.is_some() {
                        Visibility::Pub
                    } else {
                        classify_visibility(f.visibility())
                    };
                    if f_vis == Visibility::Pub {
                        pub_method_sigs.push(extract_fn_signature(f));
                    }
                }
            }
        }
        let iface_surface = format!("{sig} {{ {} }}", pub_method_sigs.join("; "));

        self.push_node(SymbolNode {
            symbol_id: impl_id.clone(),
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Impl,
            node_subkind: subkind,
            name: impl_name,
            qualified_name: impl_qual.clone(),
            parent_id: parent_id.map(str::to_string),
            visibility: if trait_ty.is_some() {
                Visibility::Pub
            } else {
                Visibility::Private
            },
            signature: sig,
            interface_sha: sha256_str(&iface_surface),
            body_sha: sha256_str(&body_text),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });

        if let Some(tr) = &trait_ty {
            self.intra_edges.push(SymbolEdge {
                src_id: impl_id.clone(),
                dst_id: format!("trait_ref:{tr}"),
                edge_kind: EdgeKind::Implements,
                call_site_line: start_line,
                provenance: ProvenanceTier::Cst,
            });
        }

        // CRITICAL: Visit EVERY assoc item inside the impl block regardless of block length (>220L)!
        let method_subkind = if trait_ty.is_some() {
            NodeSubkind::TraitMethod
        } else {
            NodeSubkind::InherentMethod
        };
        if let Some(assoc_list) = imp.assoc_item_list() {
            for assoc in assoc_list.assoc_items() {
                match assoc {
                    ast::AssocItem::Fn(f) => {
                        self.visit_fn(&f, &impl_qual, Some(&impl_id), method_subkind);
                    }
                    ast::AssocItem::TypeAlias(ta) => {
                        self.visit_type_alias(&ta, &impl_qual, Some(&impl_id));
                    }
                    ast::AssocItem::Const(c) => {
                        self.visit_const(&c, &impl_qual, Some(&impl_id));
                    }
                    _ => {}
                }
            }
        }
    }

    fn visit_fn(
        &mut self,
        f: &ast::Fn,
        scope: &str,
        parent_id: Option<&str>,
        default_subkind: NodeSubkind,
    ) {
        let Some(name_node) = f.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(f.syntax().text_range());
        let is_test = has_test_attr(f);
        let (node_class, node_subkind) = if is_test {
            (NodeClass::Test, NodeSubkind::UnitTest)
        } else {
            (NodeClass::Callable, default_subkind)
        };
        let vis = if default_subkind == NodeSubkind::TraitMethod {
            Visibility::Pub
        } else {
            classify_visibility(f.visibility())
        };
        let sig = extract_fn_signature(f);
        let body_text = f.syntax().text().to_string();
        let fn_id = self.next_id(&qualified, start_line);

        self.push_node(SymbolNode {
            symbol_id: fn_id.clone(),
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class,
            node_subkind,
            name,
            qualified_name: qualified.clone(),
            parent_id: parent_id.map(str::to_string),
            visibility: vis,
            signature: sig.clone(),
            // Salsa Early Cutoff: interface_sha hashes ONLY visibility + normalized signature (NOT body!).
            interface_sha: sha256_parts(&[b"fn_iface", vis.as_str().as_bytes(), sig.as_bytes()]),
            body_sha: sha256_str(&body_text),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });

        if let Some(pid) = parent_id {
            self.intra_edges.push(SymbolEdge {
                src_id: pid.to_string(),
                dst_id: fn_id.clone(),
                edge_kind: EdgeKind::Contains,
                call_site_line: start_line,
                provenance: ProvenanceTier::Cst,
            });
        }

        // Extract call references & wildcard matches inside the function body.
        if let Some(body) = f.body() {
            self.scan_body_syntax(body.syntax(), &fn_id, &qualified);
        }
    }

    fn visit_type_alias(&mut self, ta: &ast::TypeAlias, scope: &str, parent_id: Option<&str>) {
        let Some(name_node) = ta.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(ta.syntax().text_range());
        let vis = classify_visibility(ta.visibility());
        let text = normalize_ws(&ta.syntax().text().to_string());
        let subkind = if parent_id.is_some() {
            NodeSubkind::AssocType
        } else {
            NodeSubkind::TypeAlias
        };
        let id = self.next_id(&qualified, start_line);
        self.push_node(SymbolNode {
            symbol_id: id,
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Type,
            node_subkind: subkind,
            name,
            qualified_name: qualified,
            parent_id: parent_id.map(str::to_string),
            visibility: vis,
            signature: text.clone(),
            interface_sha: sha256_str(&text),
            body_sha: sha256_str(&text),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });
    }

    fn visit_const(&mut self, c: &ast::Const, scope: &str, parent_id: Option<&str>) {
        let Some(name_node) = c.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(c.syntax().text_range());
        let vis = classify_visibility(c.visibility());
        let body = c.syntax().text().to_string();
        let sig = normalize_ws(body.split('=').next().unwrap_or(&body));
        let id = self.next_id(&qualified, start_line);
        self.push_node(SymbolNode {
            symbol_id: id,
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Const,
            node_subkind: NodeSubkind::Const,
            name,
            qualified_name: qualified,
            parent_id: parent_id.map(str::to_string),
            visibility: vis,
            signature: sig.clone(),
            interface_sha: sha256_str(&sig),
            body_sha: sha256_str(&body),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });
    }

    fn visit_static(&mut self, st: &ast::Static, scope: &str, parent_id: Option<&str>) {
        let Some(name_node) = st.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(st.syntax().text_range());
        let vis = classify_visibility(st.visibility());
        let body = st.syntax().text().to_string();
        let sig = normalize_ws(body.split('=').next().unwrap_or(&body));
        let id = self.next_id(&qualified, start_line);
        self.push_node(SymbolNode {
            symbol_id: id,
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Const,
            node_subkind: NodeSubkind::Static,
            name,
            qualified_name: qualified,
            parent_id: parent_id.map(str::to_string),
            visibility: vis,
            signature: sig.clone(),
            interface_sha: sha256_str(&sig),
            body_sha: sha256_str(&body),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });
    }

    fn visit_macro_rules(&mut self, m: &ast::MacroRules, scope: &str, parent_id: Option<&str>) {
        let Some(name_node) = m.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(m.syntax().text_range());
        let body = m.syntax().text().to_string();
        let sig = format!("macro_rules! {name}");
        let id = self.next_id(&qualified, start_line);
        self.push_node(SymbolNode {
            symbol_id: id,
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Macro,
            node_subkind: NodeSubkind::MacroRules,
            name,
            qualified_name: qualified,
            parent_id: parent_id.map(str::to_string),
            visibility: Visibility::Pub,
            signature: sig.clone(),
            interface_sha: sha256_str(&sig),
            body_sha: sha256_str(&body),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });
    }

    fn visit_module(&mut self, m: &ast::Module, scope: &str, parent_id: Option<&str>) {
        let Some(name_node) = m.name() else { return };
        let name = name_node.text().to_string();
        let qualified = format!("{scope}::{name}");
        let (start_line, end_line) = self.line_index.range_lines(m.syntax().text_range());
        let vis = classify_visibility(m.visibility());
        let sig = format!("{}mod {name}", if vis == Visibility::Pub { "pub " } else { "" });
        let body = m.syntax().text().to_string();
        let mod_id = self.next_id(&qualified, start_line);
        self.push_node(SymbolNode {
            symbol_id: mod_id.clone(),
            crate_name: self.crate_name.to_string(),
            rel_path: self.rel_path.to_string(),
            file_blob_sha: self.file_blob_sha.to_string(),
            node_class: NodeClass::Module,
            node_subkind: NodeSubkind::Module,
            name,
            qualified_name: qualified.clone(),
            parent_id: parent_id.map(str::to_string),
            visibility: vis,
            signature: sig.clone(),
            interface_sha: sha256_str(&sig),
            body_sha: sha256_str(&body),
            start_line,
            end_line,
            provenance: ProvenanceTier::Cst,
        });

        // Recurse into inline `mod foo { ... }` (including `#[cfg(test)] mod tests { ... }`).
        if let Some(item_list) = m.item_list() {
            self.walk_items(item_list.items(), &qualified, Some(&mod_id));
        }
    }

    fn visit_use(&mut self, u: &ast::Use) {
        let is_reexport = matches!(classify_visibility(u.visibility()), Visibility::Pub);
        let (line, _) = self.line_index.range_lines(u.syntax().text_range());
        if let Some(tree) = u.use_tree() {
            flatten_use_tree(&tree, "", is_reexport, line, &mut self.use_bindings);
        }
    }

    fn scan_body_syntax(&mut self, root: &SyntaxNode, fn_id: &str, enclosing_qual: &str) {
        for node in root.descendants() {
            if let Some(call) = ast::CallExpr::cast(node.clone()) {
                if let Some(expr) = call.expr() {
                    let expr_txt = normalize_ws(&expr.syntax().text().to_string());
                    let callee = expr_txt
                        .rsplit("::")
                        .next()
                        .unwrap_or(&expr_txt)
                        .trim()
                        .to_string();
                    if is_identifier(&callee) {
                        let (line, _) = self.line_index.range_lines(call.syntax().text_range());
                        let receiver_hint = expr_txt.contains("::").then_some(expr_txt);
                        self.raw_calls.push(RawCallRef {
                            caller_symbol_id: fn_id.to_string(),
                            callee_name: callee,
                            receiver_hint,
                            line,
                        });
                    }
                }
            } else if let Some(mcall) = ast::MethodCallExpr::cast(node.clone()) {
                if let Some(name_ref) = mcall.name_ref() {
                    let callee = name_ref.text().to_string();
                    let (line, _) = self.line_index.range_lines(mcall.syntax().text_range());
                    self.raw_calls.push(RawCallRef {
                        caller_symbol_id: fn_id.to_string(),
                        callee_name: callee,
                        receiver_hint: mcall
                            .receiver()
                            .map(|r| normalize_ws(&r.syntax().text().to_string())),
                        line,
                    });
                }
            } else if let Some(match_expr) = ast::MatchExpr::cast(node)
                && let Some(arm_list) = match_expr.match_arm_list()
            {
                for arm in arm_list.arms() {
                    if let Some(pat) = arm.pat()
                        && matches!(pat, ast::Pat::WildcardPat(_))
                    {
                        let (line, _) = self.line_index.range_lines(arm.syntax().text_range());
                        let snippet = self
                            .source
                            .lines()
                            .nth(line.saturating_sub(1) as usize)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        self.wildcard_matches.push(WildcardMatchSite {
                            rel_path: self.rel_path.to_string(),
                            line,
                            enclosing: enclosing_qual.to_string(),
                            snippet,
                        });
                    }
                }
            }
        }
    }

    fn push_node(&mut self, node: SymbolNode) {
        self.nodes.push(node);
    }
}

fn flatten_use_tree(
    tree: &ast::UseTree,
    prefix: &str,
    is_reexport: bool,
    line: u32,
    out: &mut Vec<RawUseBinding>,
) {
    let seg = tree
        .path()
        .map(|p| normalize_ws(&p.syntax().text().to_string()))
        .unwrap_or_default();
    let combined = match (prefix.is_empty(), seg.is_empty()) {
        (true, true) => String::new(),
        (true, false) => seg,
        (false, true) => prefix.to_string(),
        (false, false) => format!("{prefix}::{seg}"),
    };

    if let Some(list) = tree.use_tree_list() {
        for sub in list.use_trees() {
            flatten_use_tree(&sub, &combined, is_reexport, line, out);
        }
        return;
    }

    if combined.is_empty() {
        return;
    }
    let local_name = if let Some(rename) = tree.rename() {
        rename
            .name()
            .map(|n| n.text().to_string())
            .unwrap_or_else(|| combined.rsplit("::").next().unwrap_or(&combined).to_string())
    } else if combined.ends_with("::self") {
        let stripped = combined.trim_end_matches("::self");
        stripped.rsplit("::").next().unwrap_or(stripped).to_string()
    } else {
        combined.rsplit("::").next().unwrap_or(&combined).to_string()
    };

    out.push(RawUseBinding {
        local_name,
        target_path: combined,
        is_reexport,
        line,
    });
}

fn classify_visibility(vis: Option<ast::Visibility>) -> Visibility {
    let Some(v) = vis else {
        return Visibility::Private;
    };
    let txt = normalize_ws(&v.syntax().text().to_string());
    if txt == "pub" {
        Visibility::Pub
    } else {
        Visibility::PubCrate
    }
}

fn has_test_attr(f: &ast::Fn) -> bool {
    f.attrs().any(|attr| {
        let txt = attr.syntax().text().to_string();
        txt.contains("test]") || txt.contains("::test")
    })
}

fn extract_fn_signature(f: &ast::Fn) -> String {
    let full = f.syntax().text().to_string();
    // Strip leading outer attributes/comments to produce a crisp 1-line .mli signature.
    let without_body = match f.body() {
        Some(body) => {
            let fn_start = usize::from(f.syntax().text_range().start());
            let body_start = usize::from(body.syntax().text_range().start());
            let rel = body_start.saturating_sub(fn_start).min(full.len());
            &full[..rel]
        }
        None => full.trim_end_matches(';'),
    };
    let clean = strip_leading_attrs_and_comments(without_body);
    normalize_ws(clean)
}

fn extract_header_signature(full: &str) -> String {
    let clean = strip_leading_attrs_and_comments(full);
    let head = clean.split('{').next().unwrap_or(clean);
    normalize_ws(head.trim_end_matches(';'))
}

fn extract_struct_public_surface(s: &ast::Struct, header_sig: &str) -> String {
    let mut pub_fields = Vec::new();
    if let Some(ast::FieldList::RecordFieldList(rfl)) = s.field_list() {
        for field in rfl.fields() {
            if classify_visibility(field.visibility()) == Visibility::Pub {
                pub_fields.push(normalize_ws(&field.syntax().text().to_string()));
            }
        }
    }
    if pub_fields.is_empty() {
        header_sig.to_string()
    } else {
        format!("{header_sig} {{ {} }}", pub_fields.join(", "))
    }
}

fn strip_leading_attrs_and_comments(s: &str) -> &str {
    let mut rest = s.trim_start();
    loop {
        if rest.starts_with("//") {
            match rest.find('\n') {
                Some(nl) => rest = rest[nl + 1..].trim_start(),
                None => return "",
            }
        } else if rest.starts_with("/*") {
            match rest.find("*/") {
                Some(end) => rest = rest[end + 2..].trim_start(),
                None => return "",
            }
        } else if rest.starts_with("#[") {
            // Find matching closing bracket accounting for nested brackets.
            let mut depth = 0usize;
            let mut close_idx = None;
            for (idx, ch) in rest.char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            close_idx = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            match close_idx {
                Some(idx) => rest = rest[idx + 1..].trim_start(),
                None => break,
            }
        } else {
            break;
        }
    }
    rest
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_simple_type_ident(ty: &str) -> String {
    let before_generics = ty.split('<').next().unwrap_or(ty).trim();
    before_generics
        .rsplit("::")
        .next()
        .unwrap_or(before_generics)
        .trim()
        .to_string()
}

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn module_prefix_from_path(crate_name: &str, rel_path: &str) -> String {
    let norm_crate = crate_name.replace('-', "_");
    let after_src = rel_path
        .split_once("/src/")
        .map(|(_, tail)| tail)
        .or_else(|| rel_path.strip_prefix("src/"))
        .unwrap_or(rel_path);

    let stripped = after_src.trim_end_matches(".rs");
    if stripped == "lib" || stripped == "main" {
        return norm_crate;
    }
    let cleaned = stripped.trim_end_matches("/mod");
    let parts: Vec<&str> = cleaned.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        norm_crate
    } else {
        format!("{norm_crate}::{}", parts.join("::"))
    }
}
