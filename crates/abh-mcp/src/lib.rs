use abh_algorithms::{shortest_paths, EdgeProfile, PathOptions, PathResult};
use abh_cache::{read_cache, read_manifest, write_cache, CacheManifest, WriteOptions};
use abh_graph::{merge_graphs, Graph};
use abh_ingest::{ingest_paths, ingest_source_files, IngestOptions};
use abh_query::{execute_query, search_nodes, QueryResult, SearchOptions};
use abh_schema::{EdgeId, NodeId, NodeKind, PropertyValue};
use anyhow::{Context, Result};
use rmcp::{
    handler::server::wrapper::{Json, Parameters},
    schemars::JsonSchema,
    tool, tool_handler, tool_router,
    transport::stdio,
    ErrorData, ServerHandler, ServiceExt,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, path::PathBuf, str::FromStr, sync::Arc};
use tokio::{
    runtime::Runtime,
    sync::{Mutex, RwLock},
    task::spawn_blocking,
};

const DEFAULT_RESULT_LIMIT: usize = 100;
const MAX_RESULT_LIMIT: usize = 500;
const DEFAULT_EDGE_LIMIT: usize = 50;
const MAX_PATH_DEPTH: usize = 32;
const MAX_PATH_LIMIT: usize = 50;

#[derive(Debug, Clone)]
pub struct McpOptions {
    pub cache: PathBuf,
}

#[derive(Clone)]
pub struct ArtBloodMcp {
    cache: Arc<PathBuf>,
    graph: Arc<RwLock<Option<Arc<Graph>>>>,
    manifest: Arc<RwLock<Option<CacheManifest>>>,
    mutation: Arc<Mutex<()>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchNodesParams {
    /// Text, wildcard pattern, or regular expression to search for.
    pub query: String,
    /// Optional BloodHound node kind, such as User, Group, or Computer.
    pub kind: Option<String>,
    #[serde(default)]
    pub exact: bool,
    #[serde(default)]
    pub regex: bool,
    /// Maximum results to return (default 50, maximum 500).
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetNodeParams {
    /// Numeric node id, name, SID, distinguished name, or object id.
    pub node: String,
    #[serde(default)]
    pub direction: EdgeDirection,
    /// Maximum total relationships to include (default 50, maximum 500).
    pub edge_limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeDirection {
    Incoming,
    Outgoing,
    #[default]
    Both,
    None,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetEdgeParams {
    pub edge_id: EdgeId,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryGraphParams {
    /// Native ArtBlood DSL or the supported Cypher subset.
    pub query: String,
    /// Maximum results to return (default 100, maximum 500).
    pub max_results: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShortestPathsParams {
    /// Source node identity or selector such as owned.
    pub from: String,
    /// Target node identity or selector such as tier0.
    pub to: String,
    /// One of all, attack, acl, membership, session, admin, cert, or azure.
    pub profile: Option<String>,
    /// Maximum traversal depth (default 8, maximum 32).
    pub max_depth: Option<usize>,
    /// Maximum paths to return (default 10, maximum 50).
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum IngestMode {
    Create,
    Append,
    Replace,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestParams {
    /// SharpHound JSON files, ZIP archives, or directories.
    pub inputs: Vec<String>,
    /// Required cache action. There are no interactive prompts over MCP.
    pub mode: IngestMode,
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub allow_unknown: bool,
    pub threads: Option<usize>,
    pub source_name: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
struct ObjectResponse {
    #[serde(flatten)]
    fields: BTreeMap<String, Value>,
}

impl ArtBloodMcp {
    pub async fn new(options: McpOptions) -> Result<Self> {
        let server = Self {
            cache: Arc::new(options.cache),
            graph: Arc::new(RwLock::new(None)),
            manifest: Arc::new(RwLock::new(None)),
            mutation: Arc::new(Mutex::new(())),
        };
        if server.cache.exists() {
            server.reload().await?;
        }
        Ok(server)
    }

    async fn graph(&self) -> Result<Arc<Graph>, ErrorData> {
        self.graph.read().await.clone().ok_or_else(|| {
            ErrorData::resource_not_found(
                format!(
                    "ArtBlood cache is not loaded at {}; call ingest with mode=create or create it with `abh ingest` and call reload_cache",
                    self.cache.display()
                ),
                None,
            )
        })
    }

    async fn reload(&self) -> Result<()> {
        let cache = (*self.cache).clone();
        let (graph, manifest) = spawn_blocking(move || -> Result<_> {
            let graph = read_cache(&cache)
                .with_context(|| format!("failed to read cache {}", cache.display()))?;
            let manifest = read_manifest(&cache)
                .with_context(|| format!("failed to read manifest {}", cache.display()))?;
            Ok((graph, manifest))
        })
        .await
        .context("cache reload task failed")??;
        *self.graph.write().await = Some(Arc::new(graph));
        *self.manifest.write().await = Some(manifest);
        Ok(())
    }
}

#[tool_router]
impl ArtBloodMcp {
    #[tool(
        description = "Use first for BloodHound or Active Directory analysis to confirm the ArtBlood cache is loaded and inspect graph totals, node kinds, relationship kinds, and manifest metadata.",
        annotations(
            title = "Graph statistics",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn graph_stats(&self) -> Result<Json<ObjectResponse>, ErrorData> {
        let graph = self.graph().await?;
        let manifest = self.manifest.read().await.clone();
        Ok(object_response(stats_json(&graph, manifest.as_ref())))
    }

    #[tool(
        description = "Resolve an Active Directory or BloodHound identity before requesting details or paths. Searches ArtBlood nodes by name, SID, distinguished name, or object id; use query \"*\" with a kind to list candidates.",
        annotations(
            title = "Search nodes",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn search_nodes(
        &self,
        Parameters(params): Parameters<SearchNodesParams>,
    ) -> Result<Json<ObjectResponse>, ErrorData> {
        if params.query.is_empty() {
            return Err(invalid("query must not be empty"));
        }
        let limit = bounded_limit(params.limit, 50, MAX_RESULT_LIMIT)?;
        let kind = params
            .kind
            .as_deref()
            .map(NodeKind::from_str)
            .transpose()
            .map_err(|error| invalid(error.to_string()))?;
        let graph = self.graph().await?;
        let result_graph = graph.clone();
        let query = params.query;
        let ids = spawn_blocking(move || {
            search_nodes(
                &result_graph,
                &query,
                SearchOptions {
                    kind,
                    exact: params.exact,
                    regex: params.regex,
                    limit: limit + 1,
                },
            )
        })
        .await
        .map_err(join_error)?
        .map_err(tool_error)?;
        let truncated = ids.len() > limit;
        let nodes = ids
            .into_iter()
            .take(limit)
            .filter_map(|id| node_summary(&graph, id))
            .collect::<Vec<_>>();
        Ok(object_response(json!({
            "result_type": "nodes",
            "items": nodes,
            "count": nodes.len(),
            "truncated": truncated
        })))
    }

    #[tool(
        description = "Inspect an Active Directory object resolved by search_nodes. Returns the ArtBlood node, raw properties, and bounded incoming or outgoing relationships.",
        annotations(
            title = "Get node",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_node(
        &self,
        Parameters(params): Parameters<GetNodeParams>,
    ) -> Result<Json<ObjectResponse>, ErrorData> {
        let limit = bounded_limit(params.edge_limit, DEFAULT_EDGE_LIMIT, MAX_RESULT_LIMIT)?;
        let graph = self.graph().await?;
        let id = graph
            .resolve_node(&params.node)
            .ok_or_else(|| invalid(format!("node not found: {}", params.node)))?;
        let mut relationships = Vec::new();
        let mut total = 0usize;
        if matches!(
            params.direction,
            EdgeDirection::Outgoing | EdgeDirection::Both
        ) {
            for edge in graph.outgoing_edges(id) {
                total += 1;
                if relationships.len() < limit {
                    relationships.push(edge_json(&graph, edge.id));
                }
            }
        }
        if matches!(
            params.direction,
            EdgeDirection::Incoming | EdgeDirection::Both
        ) {
            for edge in graph.incoming_edges(id) {
                total += 1;
                if relationships.len() < limit {
                    relationships.push(edge_json(&graph, edge.id));
                }
            }
        }
        Ok(object_response(json!({
            "node": node_json(&graph, id),
            "relationships": relationships,
            "relationship_count": relationships.len(),
            "total_relationship_count": total,
            "truncated": total > relationships.len()
        })))
    }

    #[tool(
        description = "Inspect one BloodHound relationship returned by another ArtBlood tool, including its source, target, kind, flags, and raw properties.",
        annotations(
            title = "Get relationship",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_edge(
        &self,
        Parameters(params): Parameters<GetEdgeParams>,
    ) -> Result<Json<ObjectResponse>, ErrorData> {
        let graph = self.graph().await?;
        if graph.edge(params.edge_id).is_none() {
            return Err(invalid(format!("edge not found: {}", params.edge_id)));
        }
        Ok(object_response(edge_json(&graph, params.edge_id)))
    }

    #[tool(
        description = "Use ArtBlood's native DSL or supported Cypher subset for filtered BloodHound graph questions that are more specific than identity search or shortest-path analysis.",
        annotations(
            title = "Query graph",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn query_graph(
        &self,
        Parameters(params): Parameters<QueryGraphParams>,
    ) -> Result<Json<ObjectResponse>, ErrorData> {
        if params.query.trim().is_empty() {
            return Err(invalid("query must not be empty"));
        }
        let limit = bounded_limit(params.max_results, DEFAULT_RESULT_LIMIT, MAX_RESULT_LIMIT)?;
        let graph = self.graph().await?;
        let result_graph = graph.clone();
        let query = params.query;
        let result = spawn_blocking(move || execute_query(&result_graph, &query))
            .await
            .map_err(join_error)?
            .map_err(tool_error)?;
        Ok(object_response(query_result_json(&graph, result, limit)))
    }

    #[tool(
        description = "Use for natural-language BloodHound path questions such as \"is there a path from user GUI to the domain?\" Resolve ambiguous endpoints with search_nodes, then find bounded paths using attack, all, ACL, membership, session, admin, certificate, or Azure relationships.",
        annotations(
            title = "Shortest paths",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn shortest_paths(
        &self,
        Parameters(params): Parameters<ShortestPathsParams>,
    ) -> Result<Json<ObjectResponse>, ErrorData> {
        let max_depth = bounded_limit(params.max_depth, 8, MAX_PATH_DEPTH)?;
        let limit = bounded_limit(params.limit, 10, MAX_PATH_LIMIT)?;
        let profile = EdgeProfile::from_str(params.profile.as_deref().unwrap_or("attack"))
            .map_err(|error| invalid(error.to_string()))?;
        let graph = self.graph().await?;
        let starts = graph.resolve_nodes(&params.from);
        let targets = graph.resolve_nodes(&params.to);
        if starts.is_empty() {
            return Err(invalid(format!(
                "no source nodes resolved from {}",
                params.from
            )));
        }
        if targets.is_empty() {
            return Err(invalid(format!(
                "no target nodes resolved from {}",
                params.to
            )));
        }
        let result_graph = graph.clone();
        let paths = spawn_blocking(move || {
            shortest_paths(
                &result_graph,
                &starts,
                &targets,
                PathOptions {
                    profile,
                    max_depth,
                    limit: limit + 1,
                },
            )
        })
        .await
        .map_err(join_error)?;
        let truncated = paths.len() > limit;
        let items = paths
            .iter()
            .take(limit)
            .map(|path| path_json(&graph, path))
            .collect::<Vec<_>>();
        Ok(object_response(json!({
            "result_type": "paths",
            "items": items,
            "count": items.len(),
            "truncated": truncated
        })))
    }

    #[tool(
        description = "Reload this MCP server's fixed ArtBlood cache after an external abh process changes it. Use this instead of searching cache files directly.",
        annotations(
            title = "Reload cache",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn reload_cache(&self) -> Result<Json<ObjectResponse>, ErrorData> {
        let _guard = self.mutation.lock().await;
        self.reload().await.map_err(tool_error)?;
        let graph = self.graph().await?;
        let manifest = self.manifest.read().await.clone();
        Ok(object_response(stats_json(&graph, manifest.as_ref())))
    }

    #[tool(
        description = "Import SharpHound JSON files, ZIP archives, or directories into this server's fixed ArtBlood cache. This is the MCP write path for BloodHound data and requires explicit create, append, or replace mode.",
        annotations(
            title = "Ingest SharpHound data",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn ingest(
        &self,
        Parameters(params): Parameters<IngestParams>,
    ) -> Result<Json<ObjectResponse>, ErrorData> {
        if params.inputs.is_empty() {
            return Err(invalid("inputs must contain at least one path"));
        }
        if params.threads == Some(0) {
            return Err(invalid("threads must be greater than zero"));
        }
        let _guard = self.mutation.lock().await;
        let cache = (*self.cache).clone();
        let inputs = params.inputs.iter().map(PathBuf::from).collect::<Vec<_>>();
        let mode = params.mode;
        let source_name = params.source_name.clone();
        let options = IngestOptions {
            strict: params.strict,
            allow_unknown: params.allow_unknown || !params.strict,
            threads: params.threads,
            source_name: source_name.clone(),
            progress: false,
            ..IngestOptions::default()
        };
        let (graph, manifest) = spawn_blocking(move || -> Result<_> {
            match mode {
                IngestMode::Create if cache.exists() => {
                    anyhow::bail!("cache {} already exists", cache.display())
                }
                IngestMode::Append if !cache.exists() => {
                    anyhow::bail!(
                        "cannot append because cache {} does not exist",
                        cache.display()
                    )
                }
                _ => {}
            }
            let imported = ingest_paths(&inputs, &options)?;
            let input_sources = ingest_source_files(&inputs, source_name.as_deref());
            let (graph, source_files, force) = match mode {
                IngestMode::Append => {
                    let existing = read_cache(&cache).with_context(|| {
                        format!("reading existing cache {} for append", cache.display())
                    })?;
                    let mut source_files = read_manifest(&cache)
                        .with_context(|| {
                            format!("reading cache manifest {} for append", cache.display())
                        })?
                        .source_files;
                    source_files.extend(input_sources);
                    source_files.sort();
                    source_files.dedup();
                    (merge_graphs([&existing, &imported])?, source_files, true)
                }
                IngestMode::Create => (imported, input_sources, false),
                IngestMode::Replace => (imported, input_sources, true),
            };
            write_cache(
                &cache,
                &graph,
                &WriteOptions {
                    force,
                    source_files,
                },
            )
            .with_context(|| format!("writing cache {}", cache.display()))?;
            let manifest = read_manifest(&cache)?;
            Ok((graph, manifest))
        })
        .await
        .map_err(join_error)?
        .map_err(tool_error)?;
        let graph = Arc::new(graph);
        *self.graph.write().await = Some(graph.clone());
        *self.manifest.write().await = Some(manifest.clone());
        Ok(object_response(json!({
            "mode": mode,
            "inputs": params.inputs,
            "cache": self.cache.display().to_string(),
            "graph": stats_json(&graph, Some(&manifest))
        })))
    }
}

#[tool_handler(
    name = "artblood",
    instructions = "ArtBlood is the authoritative local source for BloodHound and Active Directory graph data. For questions about AD users, groups, computers, domains, permissions, relationships, privilege escalation, or attack paths, use these ArtBlood tools before shell commands, repository search, or guessing. Start with graph_stats to verify the cache. Resolve names with search_nodes, then use get_node, get_edge, query_graph, or shortest_paths. For requests like \"path from user GUI to the domain,\" search for the User and Domain endpoints and call shortest_paths. Keep limits small. Use reload_cache after external `abh` changes. Ingest writes the fixed cache and requires an explicit mode."
)]
impl ServerHandler for ArtBloodMcp {}

pub fn run_stdio(options: McpOptions) -> Result<()> {
    Runtime::new()?.block_on(async move {
        let server = ArtBloodMcp::new(options).await?;
        let service = server.serve(stdio()).await?;
        service.waiting().await?;
        Ok(())
    })
}

fn bounded_limit(value: Option<usize>, default: usize, maximum: usize) -> Result<usize, ErrorData> {
    let value = value.unwrap_or(default);
    if value == 0 || value > maximum {
        return Err(invalid(format!(
            "limit must be between 1 and {maximum}, received {value}"
        )));
    }
    Ok(value)
}

fn invalid(message: impl Into<String>) -> ErrorData {
    ErrorData::invalid_params(message.into(), None)
}

fn tool_error(error: impl std::fmt::Display) -> ErrorData {
    ErrorData::invalid_request(error.to_string(), None)
}

fn join_error(error: tokio::task::JoinError) -> ErrorData {
    ErrorData::internal_error(format!("ArtBlood worker task failed: {error}"), None)
}

fn object_response(value: Value) -> Json<ObjectResponse> {
    let fields = value
        .as_object()
        .expect("ArtBlood MCP responses must be JSON objects")
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    Json(ObjectResponse { fields })
}

fn stats_json(graph: &Graph, manifest: Option<&CacheManifest>) -> Value {
    let mut node_kinds = BTreeMap::<String, usize>::new();
    let mut edge_kinds = BTreeMap::<String, usize>::new();
    for node in &graph.nodes {
        *node_kinds.entry(node.kind.to_string()).or_default() += 1;
    }
    for edge in &graph.edges {
        *edge_kinds.entry(edge.kind.to_string()).or_default() += 1;
    }
    json!({
        "node_count": graph.nodes.len(),
        "edge_count": graph.edges.len(),
        "node_kinds": node_kinds,
        "edge_kinds": edge_kinds,
        "manifest": manifest
    })
}

fn node_summary(graph: &Graph, id: NodeId) -> Option<Value> {
    let node = graph.node(id)?;
    Some(json!({
        "id": id,
        "kind": node.kind.to_string(),
        "name": graph.str(node.primary_name),
        "object_id": node.object_id.map(|value| graph.str(value)),
        "sid": node.sid.map(|value| graph.str(value)),
        "distinguished_name": node.distinguished_name.map(|value| graph.str(value)),
        "flags": node.flags.0
    }))
}

fn node_json(graph: &Graph, id: NodeId) -> Value {
    let mut value = node_summary(graph, id).unwrap_or(Value::Null);
    if let Value::Object(object) = &mut value {
        object.insert("properties".to_owned(), properties_json(graph, id, false));
    }
    value
}

fn edge_json(graph: &Graph, id: EdgeId) -> Value {
    let Some(edge) = graph.edge(id) else {
        return Value::Null;
    };
    json!({
        "id": edge.id,
        "kind": edge.kind.to_string(),
        "source": node_summary(graph, edge.src),
        "target": node_summary(graph, edge.dst),
        "flags": edge.flags.0,
        "properties": properties_json(graph, id, true)
    })
}

fn properties_json(graph: &Graph, id: u32, edge: bool) -> Value {
    let properties = if edge {
        graph.edge_props.get(id as usize)
    } else {
        graph.node_props.get(id as usize)
    };
    let mut values = Map::new();
    if let Some(properties) = properties {
        for (key, value) in properties {
            values.insert(graph.str(*key).to_owned(), property_json(graph, value));
        }
    }
    Value::Object(values)
}

fn property_json(graph: &Graph, value: &PropertyValue) -> Value {
    match value {
        PropertyValue::String(id) => Value::String(graph.str(*id).to_owned()),
        PropertyValue::Bool(value) => Value::Bool(*value),
        PropertyValue::I64(value) => json!(value),
        PropertyValue::U64(value) => json!(value),
        PropertyValue::F64(value) => json!(value),
    }
}

fn path_json(graph: &Graph, path: &PathResult) -> Value {
    json!({
        "length": path.length,
        "risk": path.risk,
        "nodes": path.nodes.iter().filter_map(|id| node_summary(graph, *id)).collect::<Vec<_>>(),
        "edges": path.edges.iter().map(|id| edge_json(graph, *id)).collect::<Vec<_>>()
    })
}

fn query_result_json(graph: &Graph, result: QueryResult, limit: usize) -> Value {
    match result {
        QueryResult::Nodes(ids) => {
            let total = ids.len();
            let items = ids
                .into_iter()
                .take(limit)
                .filter_map(|id| node_summary(graph, id))
                .collect::<Vec<_>>();
            result_json("nodes", items, total, limit)
        }
        QueryResult::Edges(ids) => {
            let total = ids.len();
            let items = ids
                .into_iter()
                .take(limit)
                .map(|id| edge_json(graph, id))
                .collect::<Vec<_>>();
            result_json("edges", items, total, limit)
        }
        QueryResult::Paths(paths) => {
            let total = paths.len();
            let items = paths
                .iter()
                .take(limit)
                .map(|path| path_json(graph, path))
                .collect::<Vec<_>>();
            result_json("paths", items, total, limit)
        }
        QueryResult::Rows(rows) => {
            let total = rows.len();
            let items = rows
                .into_iter()
                .take(limit)
                .map(|row| {
                    Value::Object(
                        row.into_iter()
                            .map(|(key, value)| (key, Value::String(value)))
                            .collect(),
                    )
                })
                .collect::<Vec<_>>();
            result_json("rows", items, total, limit)
        }
    }
}

fn result_json(result_type: &str, items: Vec<Value>, total: usize, limit: usize) -> Value {
    json!({
        "result_type": result_type,
        "count": items.len(),
        "total_count": total,
        "truncated": total > limit,
        "items": items
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use abh_cache::{write_cache, WriteOptions};
    use abh_graph::{GraphBuilder, NodeDraft};
    use abh_schema::{NodeFlags, NodeKind};
    use std::collections::BTreeMap;
    use std::fs;
    use tempfile::TempDir;

    fn fixture_graph() -> Graph {
        let mut builder = GraphBuilder::new();
        builder
            .add_or_get_node(NodeDraft {
                kind: NodeKind::User,
                primary_name: "ALICE@CORP.LOCAL".to_owned(),
                object_id: Some("S-1-5-21-1000".to_owned()),
                sid: Some("S-1-5-21-1000".to_owned()),
                distinguished_name: Some("CN=Alice,DC=corp,DC=local".to_owned()),
                flags: NodeFlags(NodeFlags::ENABLED),
                props: BTreeMap::new(),
            })
            .unwrap();
        builder.finish().unwrap()
    }

    fn write_open_graph(directory: &std::path::Path, file: &str, id: &str, name: &str) {
        fs::create_dir_all(directory).unwrap();
        fs::write(
            directory.join(file),
            serde_json::to_vec(&json!({
                "nodes": [{"id": id, "kind": "User", "name": name}],
                "edges": []
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn query_results_are_bounded_and_structured() {
        let graph = fixture_graph();
        let result = query_result_json(&graph, QueryResult::Nodes(vec![0]), 1);
        assert_eq!(result["result_type"], "nodes");
        assert_eq!(result["count"], 1);
        assert_eq!(result["truncated"], false);
        assert_eq!(result["items"][0]["name"], "ALICE@CORP.LOCAL");
    }

    #[test]
    fn limits_reject_zero_and_excessive_values() {
        assert!(bounded_limit(Some(0), 10, 50).is_err());
        assert!(bounded_limit(Some(51), 10, 50).is_err());
        assert_eq!(bounded_limit(None, 10, 50).unwrap(), 10);
    }

    #[test]
    fn tool_catalog_has_schemas_and_safety_annotations() {
        let tools = ArtBloodMcp::tool_router().list_all();
        assert_eq!(
            tools
                .iter()
                .map(|tool| tool.name.as_ref())
                .collect::<Vec<_>>(),
            vec![
                "get_edge",
                "get_node",
                "graph_stats",
                "ingest",
                "query_graph",
                "reload_cache",
                "search_nodes",
                "shortest_paths",
            ]
        );
        for tool in &tools {
            assert_eq!(
                tool.input_schema.get("type").and_then(Value::as_str),
                Some("object")
            );
            assert!(tool.annotations.is_some(), "{}", tool.name);
        }
        let ingest = tools.iter().find(|tool| tool.name == "ingest").unwrap();
        let annotations = ingest.annotations.as_ref().unwrap();
        assert_eq!(annotations.read_only_hint, Some(false));
        assert_eq!(annotations.destructive_hint, Some(true));
        assert_eq!(annotations.idempotent_hint, Some(false));
        assert_eq!(annotations.open_world_hint, Some(true));
        let info = ArtBloodMcp {
            cache: Arc::new(PathBuf::from("unused")),
            graph: Arc::new(RwLock::new(None)),
            manifest: Arc::new(RwLock::new(None)),
            mutation: Arc::new(Mutex::new(())),
        }
        .get_info();
        assert!(info
            .instructions
            .as_deref()
            .unwrap()
            .contains("authoritative local source"));
        let shortest_paths = tools
            .iter()
            .find(|tool| tool.name == "shortest_paths")
            .unwrap();
        assert!(shortest_paths
            .description
            .as_deref()
            .unwrap()
            .contains("path from user GUI to the domain"));
    }

    #[tokio::test]
    async fn starts_without_a_cache_and_reports_the_unloaded_state() {
        let temporary = TempDir::new().unwrap();
        let cache = temporary.path().join("cache");
        let server = ArtBloodMcp::new(McpOptions { cache }).await.unwrap();
        let error = match server.graph_stats().await {
            Ok(_) => panic!("graph_stats unexpectedly succeeded"),
            Err(error) => error,
        };
        assert!(error.message.contains("cache is not loaded"));
    }

    #[tokio::test]
    async fn ingest_supports_create_append_replace_and_preserves_state_on_failure() {
        let temporary = TempDir::new().unwrap();
        let cache = temporary.path().join("cache");
        let first = temporary.path().join("first");
        let second = temporary.path().join("second");
        let replacement = temporary.path().join("replacement");
        let malformed = temporary.path().join("malformed");
        write_open_graph(&first, "users.json", "user-1", "ALICE@CORP.LOCAL");
        write_open_graph(&second, "USERS.JSON", "user-2", "BOB@CORP.LOCAL");
        write_open_graph(&replacement, "users.json", "user-3", "CAROL@CORP.LOCAL");
        fs::create_dir_all(&malformed).unwrap();
        fs::write(malformed.join("broken.json"), "{not-json").unwrap();

        let server = ArtBloodMcp::new(McpOptions {
            cache: cache.clone(),
        })
        .await
        .unwrap();
        server
            .ingest(Parameters(IngestParams {
                inputs: vec![first.display().to_string()],
                mode: IngestMode::Create,
                strict: false,
                allow_unknown: false,
                threads: None,
                source_name: Some("CORP".to_owned()),
            }))
            .await
            .unwrap();
        assert_eq!(server.graph().await.unwrap().nodes.len(), 1);

        server
            .ingest(Parameters(IngestParams {
                inputs: vec![second.display().to_string()],
                mode: IngestMode::Append,
                strict: false,
                allow_unknown: false,
                threads: None,
                source_name: Some("CORP-DELTA".to_owned()),
            }))
            .await
            .unwrap();
        assert_eq!(server.graph().await.unwrap().nodes.len(), 2);
        assert_eq!(read_manifest(&cache).unwrap().source_files.len(), 2);

        let error = match server
            .ingest(Parameters(IngestParams {
                inputs: vec![malformed.display().to_string()],
                mode: IngestMode::Replace,
                strict: false,
                allow_unknown: false,
                threads: None,
                source_name: None,
            }))
            .await
        {
            Ok(_) => panic!("malformed ingestion unexpectedly succeeded"),
            Err(error) => error,
        };
        assert!(error.message.contains("broken.json"));
        assert_eq!(server.graph().await.unwrap().nodes.len(), 2);

        server
            .ingest(Parameters(IngestParams {
                inputs: vec![replacement.display().to_string()],
                mode: IngestMode::Replace,
                strict: false,
                allow_unknown: false,
                threads: None,
                source_name: None,
            }))
            .await
            .unwrap();
        let graph = server.graph().await.unwrap();
        assert_eq!(graph.nodes.len(), 1);
        assert!(graph.resolve_node("CAROL@CORP.LOCAL").is_some());
        assert!(graph.resolve_node("ALICE@CORP.LOCAL").is_none());
    }

    #[tokio::test]
    async fn reload_cache_observes_external_replacement() {
        let temporary = TempDir::new().unwrap();
        let cache = temporary.path().join("cache");
        write_cache(&cache, &fixture_graph(), &WriteOptions::default()).unwrap();
        let server = ArtBloodMcp::new(McpOptions {
            cache: cache.clone(),
        })
        .await
        .unwrap();

        let mut replacement = GraphBuilder::new();
        replacement
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ADMINS@CORP.LOCAL"))
            .unwrap();
        replacement
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "DC01@CORP.LOCAL"))
            .unwrap();
        write_cache(
            &cache,
            &replacement.finish().unwrap(),
            &WriteOptions {
                force: true,
                source_files: vec!["external".to_owned()],
            },
        )
        .unwrap();

        server.reload_cache().await.unwrap();
        let graph = server.graph().await.unwrap();
        assert_eq!(graph.nodes.len(), 2);
        assert!(graph.resolve_node("DC01@CORP.LOCAL").is_some());
    }
}
