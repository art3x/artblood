use abh_algorithms::PathResult;
use abh_graph::Graph;
use abh_schema::{EdgeId, EdgeKind, NodeId, NodeKind, PropertyValue};
use anyhow::{bail, Result};
use serde::Serialize;
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Table,
    Json,
    Jsonl,
    Csv,
    Markdown,
    Dot,
    GraphMl,
    OpenGraph,
}

impl FromStr for OutputFormat {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "table" => Ok(Self::Table),
            "json" => Ok(Self::Json),
            "jsonl" => Ok(Self::Jsonl),
            "csv" => Ok(Self::Csv),
            "markdown" | "md" => Ok(Self::Markdown),
            "dot" => Ok(Self::Dot),
            "graphml" => Ok(Self::GraphMl),
            "opengraph" | "open-graph" => Ok(Self::OpenGraph),
            _ => bail!("unsupported output format: {value}"),
        }
    }
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Table => "table",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
            Self::Markdown => "markdown",
            Self::Dot => "dot",
            Self::GraphMl => "graphml",
            Self::OpenGraph => "opengraph",
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    pub id: NodeId,
    pub kind: NodeKind,
    pub name: String,
    pub object_id: Option<String>,
    pub sid: Option<String>,
    pub distinguished_name: Option<String>,
    pub flags: u32,
}

impl NodeView {
    pub fn from_graph(graph: &Graph, id: NodeId) -> Option<Self> {
        let node = graph.node(id)?;
        Some(Self {
            id,
            kind: node.kind,
            name: graph.str(node.primary_name).to_owned(),
            object_id: node.object_id.map(|id| graph.str(id).to_owned()),
            sid: node.sid.map(|id| graph.str(id).to_owned()),
            distinguished_name: node.distinguished_name.map(|id| graph.str(id).to_owned()),
            flags: node.flags.0,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EdgeView {
    pub id: EdgeId,
    pub kind: EdgeKind,
    pub src: NodeId,
    pub src_name: String,
    pub dst: NodeId,
    pub dst_name: String,
    pub flags: u32,
}

impl EdgeView {
    pub fn from_graph(graph: &Graph, id: EdgeId) -> Option<Self> {
        let edge = graph.edge(id)?;
        Some(Self {
            id,
            kind: edge.kind,
            src: edge.src,
            src_name: graph.node_name(edge.src).to_owned(),
            dst: edge.dst,
            dst_name: graph.node_name(edge.dst).to_owned(),
            flags: edge.flags.0,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsView {
    pub nodes: usize,
    pub edges: usize,
    pub users: u64,
    pub groups: u64,
    pub computers: u64,
    pub domains: u64,
    pub owned_nodes: u64,
    pub tier_zero_nodes: u64,
    pub high_value_nodes: u64,
    pub by_kind: Option<Vec<KindCount>>,
    pub by_edge_kind: Option<Vec<EdgeKindCount>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KindCount {
    pub kind: NodeKind,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EdgeKindCount {
    pub kind: EdgeKind,
    pub count: u64,
}

pub fn stats_view(graph: &Graph, by_kind: bool, by_edge_kind: bool) -> StatsView {
    let kind_count = |kind| graph.kind_index.get(&kind).map(|b| b.len()).unwrap_or(0);
    let by_kind = by_kind.then(|| {
        let mut counts = graph
            .kind_index
            .iter()
            .map(|(kind, bitmap)| KindCount {
                kind: *kind,
                count: bitmap.len(),
            })
            .collect::<Vec<_>>();
        counts.sort_by_key(|entry| entry.kind);
        counts
    });
    let by_edge_kind = by_edge_kind.then(|| {
        let mut counts = std::collections::BTreeMap::<EdgeKind, u64>::new();
        for edge in &graph.edges {
            *counts.entry(edge.kind).or_default() += 1;
        }
        counts
            .into_iter()
            .map(|(kind, count)| EdgeKindCount { kind, count })
            .collect::<Vec<_>>()
    });
    StatsView {
        nodes: graph.nodes.len(),
        edges: graph.edges.len(),
        users: kind_count(NodeKind::User),
        groups: kind_count(NodeKind::Group),
        computers: kind_count(NodeKind::Computer),
        domains: kind_count(NodeKind::Domain),
        owned_nodes: graph.bitmap("owned").len(),
        tier_zero_nodes: graph.bitmap("tier_zero").len(),
        high_value_nodes: graph.bitmap("high_value").len(),
        by_kind,
        by_edge_kind,
    }
}

pub fn format_stats(view: &StatsView, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(view)?),
        OutputFormat::Jsonl => Ok(serde_json::to_string(view)?),
        OutputFormat::Markdown => {
            let mut out = String::from("| Metric | Count |\n|---|---:|\n");
            out.push_str(&format!("| Nodes | {} |\n", view.nodes));
            out.push_str(&format!("| Edges | {} |\n", view.edges));
            out.push_str(&format!("| Users | {} |\n", view.users));
            out.push_str(&format!("| Groups | {} |\n", view.groups));
            out.push_str(&format!("| Computers | {} |\n", view.computers));
            out.push_str(&format!("| Domains | {} |\n", view.domains));
            out.push_str(&format!("| Owned nodes | {} |\n", view.owned_nodes));
            out.push_str(&format!("| Tier-zero nodes | {} |\n", view.tier_zero_nodes));
            out.push_str(&format!(
                "| High-value nodes | {} |\n",
                view.high_value_nodes
            ));
            Ok(out)
        }
        _ => {
            let mut out = String::new();
            out.push_str(&format!("Nodes: {}\n", view.nodes));
            out.push_str(&format!("Edges: {}\n", view.edges));
            out.push_str(&format!("Users: {}\n", view.users));
            out.push_str(&format!("Groups: {}\n", view.groups));
            out.push_str(&format!("Computers: {}\n", view.computers));
            out.push_str(&format!("Domains: {}\n", view.domains));
            out.push_str(&format!("Owned nodes: {}\n", view.owned_nodes));
            out.push_str(&format!("Tier-zero nodes: {}\n", view.tier_zero_nodes));
            out.push_str(&format!("High-value nodes: {}\n", view.high_value_nodes));
            if let Some(counts) = &view.by_kind {
                out.push_str("\nNode kinds:\n");
                for count in counts {
                    out.push_str(&format!("  {}: {}\n", count.kind, count.count));
                }
            }
            if let Some(counts) = &view.by_edge_kind {
                out.push_str("\nEdge kinds:\n");
                for count in counts {
                    out.push_str(&format!("  {}: {}\n", count.kind, count.count));
                }
            }
            Ok(out)
        }
    }
}

pub fn format_nodes(graph: &Graph, ids: &[NodeId], format: OutputFormat) -> Result<String> {
    let views = ids
        .iter()
        .filter_map(|id| NodeView::from_graph(graph, *id))
        .collect::<Vec<_>>();
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(&views)?),
        OutputFormat::Jsonl => Ok(views
            .iter()
            .map(serde_json::to_string)
            .collect::<std::result::Result<Vec<_>, _>>()?
            .join("\n")),
        OutputFormat::Csv => {
            let mut writer = csv::Writer::from_writer(Vec::new());
            for view in &views {
                writer.serialize(view)?;
            }
            Ok(String::from_utf8(writer.into_inner()?)?)
        }
        OutputFormat::Markdown => {
            let mut out = String::from("| Id | Kind | Name |\n|---:|---|---|\n");
            for view in &views {
                out.push_str(&format!(
                    "| {} | {} | {} |\n",
                    view.id, view.kind, view.name
                ));
            }
            Ok(out)
        }
        _ => Ok(views
            .iter()
            .map(|view| format!("{:>8} {:<12} {}", view.id, view.kind, view.name))
            .collect::<Vec<_>>()
            .join("\n")),
    }
}

pub fn format_edges(graph: &Graph, ids: &[EdgeId], format: OutputFormat) -> Result<String> {
    let views = ids
        .iter()
        .filter_map(|id| EdgeView::from_graph(graph, *id))
        .collect::<Vec<_>>();
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(&views)?),
        OutputFormat::Jsonl => Ok(views
            .iter()
            .map(serde_json::to_string)
            .collect::<std::result::Result<Vec<_>, _>>()?
            .join("\n")),
        OutputFormat::Csv => {
            let mut writer = csv::Writer::from_writer(Vec::new());
            for view in &views {
                writer.serialize(view)?;
            }
            Ok(String::from_utf8(writer.into_inner()?)?)
        }
        OutputFormat::Markdown => {
            let mut out = String::from("| Id | Kind | Source | Target |\n|---:|---|---|---|\n");
            for view in &views {
                out.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    view.id, view.kind, view.src_name, view.dst_name
                ));
            }
            Ok(out)
        }
        _ => Ok(views
            .iter()
            .map(|view| {
                format!(
                    "{:>8} {:<24} {} -> {}",
                    view.id, view.kind, view.src_name, view.dst_name
                )
            })
            .collect::<Vec<_>>()
            .join("\n")),
    }
}

pub fn format_paths(graph: &Graph, paths: &[PathResult], format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Json => {
            let views = paths
                .iter()
                .map(|path| path_to_json(graph, path))
                .collect::<Vec<_>>();
            Ok(serde_json::to_string_pretty(
                &serde_json::json!({ "paths": views }),
            )?)
        }
        OutputFormat::Jsonl => Ok(paths
            .iter()
            .map(|path| serde_json::to_string(&path_to_json(graph, path)))
            .collect::<std::result::Result<Vec<_>, _>>()?
            .join("\n")),
        OutputFormat::Markdown => format_paths_markdown(graph, paths),
        OutputFormat::Dot => format_paths_dot(graph, paths),
        _ => format_paths_table(graph, paths),
    }
}

pub fn format_rows(rows: &[Vec<(String, String)>], format: OutputFormat) -> Result<String> {
    if rows.is_empty() {
        return Ok(match format {
            OutputFormat::Markdown => "_No rows found._".to_owned(),
            _ => "No rows found".to_owned(),
        });
    }
    let headers = rows[0]
        .iter()
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    match format {
        OutputFormat::Json => {
            let values = rows.iter().map(|row| row_to_json(row)).collect::<Vec<_>>();
            Ok(serde_json::to_string_pretty(&values)?)
        }
        OutputFormat::Jsonl => Ok(rows
            .iter()
            .map(|row| serde_json::to_string(&row_to_json(row)))
            .collect::<std::result::Result<Vec<_>, _>>()?
            .join("\n")),
        OutputFormat::Csv => {
            let mut writer = csv::Writer::from_writer(Vec::new());
            writer.write_record(&headers)?;
            for row in rows {
                writer.write_record(row.iter().map(|(_, value)| value))?;
            }
            Ok(String::from_utf8(writer.into_inner()?)?)
        }
        OutputFormat::Markdown => {
            let mut out = String::new();
            out.push('|');
            for header in &headers {
                out.push(' ');
                out.push_str(header);
                out.push_str(" |");
            }
            out.push('\n');
            out.push('|');
            for _ in &headers {
                out.push_str("---|");
            }
            out.push('\n');
            for row in rows {
                out.push('|');
                for (_, value) in row {
                    out.push(' ');
                    out.push_str(value);
                    out.push_str(" |");
                }
                out.push('\n');
            }
            Ok(out)
        }
        _ => {
            let mut out = String::new();
            out.push_str(&headers.join("\t"));
            for row in rows {
                out.push('\n');
                out.push_str(
                    &row.iter()
                        .map(|(_, value)| value.as_str())
                        .collect::<Vec<_>>()
                        .join("\t"),
                );
            }
            Ok(out)
        }
    }
}

fn row_to_json(row: &[(String, String)]) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for (key, value) in row {
        object.insert(key.clone(), serde_json::Value::String(value.clone()));
    }
    serde_json::Value::Object(object)
}

fn path_to_json(graph: &Graph, path: &PathResult) -> serde_json::Value {
    serde_json::json!({
        "length": path.length,
        "risk": path.risk,
        "nodes": path.nodes.iter().filter_map(|id| NodeView::from_graph(graph, *id)).collect::<Vec<_>>(),
        "edges": path.edges.iter().filter_map(|id| EdgeView::from_graph(graph, *id)).collect::<Vec<_>>()
    })
}

fn format_paths_table(graph: &Graph, paths: &[PathResult]) -> Result<String> {
    if paths.is_empty() {
        return Ok("No paths found".to_owned());
    }
    let mut out = String::new();
    for (idx, path) in paths.iter().enumerate() {
        out.push_str(&format!("Path {}, length {}\n\n", idx + 1, path.length));
        for (pos, node_id) in path.nodes.iter().enumerate() {
            let node = graph.node(*node_id);
            if let Some(node) = node {
                out.push_str(&format!(
                    "[{}] {}\n",
                    node.kind,
                    graph.str(node.primary_name)
                ));
            }
            if let Some(edge_id) = path.edges.get(pos) {
                if let Some(edge) = graph.edge(*edge_id) {
                    out.push_str(&format!("  --{}-->\n", edge.kind));
                }
            }
        }
        out.push('\n');
    }
    Ok(out)
}

fn format_paths_markdown(graph: &Graph, paths: &[PathResult]) -> Result<String> {
    if paths.is_empty() {
        return Ok("_No paths found._".to_owned());
    }
    let mut out = String::new();
    for (idx, path) in paths.iter().enumerate() {
        out.push_str(&format!("## Path {}, length {}\n\n", idx + 1, path.length));
        for (pos, node_id) in path.nodes.iter().enumerate() {
            if let Some(node) = graph.node(*node_id) {
                out.push_str(&format!(
                    "- **{}** `{}`\n",
                    node.kind,
                    graph.str(node.primary_name)
                ));
            }
            if let Some(edge_id) = path.edges.get(pos) {
                if let Some(edge) = graph.edge(*edge_id) {
                    out.push_str(&format!("  - `{}`\n", edge.kind));
                }
            }
        }
        out.push('\n');
    }
    Ok(out)
}

fn format_paths_dot(graph: &Graph, paths: &[PathResult]) -> Result<String> {
    let mut out = String::from("digraph abh_paths {\n  rankdir=LR;\n");
    for path in paths {
        for node_id in &path.nodes {
            if let Some(node) = graph.node(*node_id) {
                out.push_str(&format!(
                    "  n{} [label=\"{}\\n{}\"];\n",
                    node_id,
                    dot_escape(node.kind.as_str()),
                    dot_escape(graph.str(node.primary_name))
                ));
            }
        }
        for edge_id in &path.edges {
            if let Some(edge) = graph.edge(*edge_id) {
                out.push_str(&format!(
                    "  n{} -> n{} [label=\"{}\"];\n",
                    edge.src,
                    edge.dst,
                    dot_escape(edge.kind.as_str())
                ));
            }
        }
    }
    out.push_str("}\n");
    Ok(out)
}

fn dot_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn format_property(graph: &Graph, value: &PropertyValue) -> String {
    graph.property_as_string(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_graph_export_formats() {
        assert_eq!(
            OutputFormat::from_str("graphml").unwrap(),
            OutputFormat::GraphMl
        );
        assert_eq!(
            OutputFormat::from_str("opengraph").unwrap(),
            OutputFormat::OpenGraph
        );
        assert_eq!(
            OutputFormat::from_str("open-graph").unwrap(),
            OutputFormat::OpenGraph
        );
    }
}
