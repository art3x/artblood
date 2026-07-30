use abh_algorithms::{is_attack_edge, shortest_paths, EdgeProfile, PathOptions, PathResult};
use abh_graph::Graph;
use abh_schema::{EdgeId, EdgeKind, NodeFlags, NodeId, NodeKind, PropertyValue};
use anyhow::{bail, Context, Result};
use pest::Parser;
use pest_derive::Parser;
use regex::Regex;
use regex::RegexBuilder;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::str::FromStr;

#[derive(Parser)]
#[grammar = "query.pest"]
struct PestQueryParser;

#[derive(Debug, Clone)]
pub enum QueryResult {
    Nodes(Vec<NodeId>),
    Edges(Vec<EdgeId>),
    Paths(Vec<PathResult>),
    Rows(Vec<QueryRow>),
}

pub type QueryRow = Vec<(String, String)>;

#[derive(Debug, Clone, Copy, Default)]
pub struct SearchOptions {
    pub kind: Option<NodeKind>,
    pub exact: bool,
    pub regex: bool,
    pub limit: usize,
}

/// Search node identity fields using the same matching rules as the CLI.
pub fn search_nodes(graph: &Graph, query: &str, options: SearchOptions) -> Result<Vec<NodeId>> {
    let matcher = if options.regex {
        Some(RegexBuilder::new(query).case_insensitive(true).build()?)
    } else if query.contains('*') {
        let pattern = format!("^{}$", regex::escape(query).replace("\\*", ".*"));
        Some(RegexBuilder::new(&pattern).case_insensitive(true).build()?)
    } else {
        None
    };
    let needle = query.to_ascii_lowercase();
    let limit = options.limit.max(1);
    let mut ids = Vec::new();
    for node in &graph.nodes {
        if options.kind.is_some_and(|kind| kind != node.kind) {
            continue;
        }
        let fields = [
            Some(graph.str(node.primary_name)),
            node.object_id.map(|id| graph.str(id)),
            node.sid.map(|id| graph.str(id)),
            node.distinguished_name.map(|id| graph.str(id)),
        ];
        let matched = fields.into_iter().flatten().any(|value| {
            if let Some(regex) = &matcher {
                regex.is_match(value)
            } else if options.exact {
                value.eq_ignore_ascii_case(query)
            } else {
                value.to_ascii_lowercase().contains(&needle)
            }
        });
        if matched {
            ids.push(node.id);
            if ids.len() >= limit {
                break;
            }
        }
    }
    Ok(ids)
}

#[derive(Debug, Clone, PartialEq)]
pub enum QueryLiteral {
    String(String),
    Bool(bool),
    Number(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryInsertion {
    pub query: String,
    pub cursor: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Predicate {
    key: String,
    op: PredicateOp,
    value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PredicateOp {
    Eq,
    In,
    Contains,
    GreaterThan,
    LessThan,
    GreaterThanOrEqual,
    LessThanOrEqual,
}

impl PredicateOp {
    fn is_numeric_comparison(&self) -> bool {
        matches!(
            self,
            Self::GreaterThan | Self::LessThan | Self::GreaterThanOrEqual | Self::LessThanOrEqual
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum NumericValue {
    Signed(i128),
    Unsigned(u128),
    Float(f64),
}

pub fn execute_query(graph: &Graph, query: &str) -> Result<QueryResult> {
    if query
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("match ")
    {
        return execute_cypher(graph, query);
    }
    let (function, args) = parse_function(query)?;
    match function.as_str() {
        "nodes" => execute_nodes(graph, &args).map(QueryResult::Nodes),
        "edges" => execute_edges(graph, &args).map(QueryResult::Edges),
        "path" => execute_path(graph, &args).map(QueryResult::Paths),
        _ => bail!("unsupported query function: {function}"),
    }
}

pub fn insert_node_filter(
    query: &str,
    cursor: usize,
    selected_kind: NodeKind,
    key: &str,
    value: QueryLiteral,
) -> Result<QueryInsertion> {
    let key = key.trim();
    if key.is_empty()
        || !key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        bail!("attribute key cannot be represented safely in a query");
    }
    let cursor_byte =
        char_to_byte_index(query, cursor).context("query cursor is outside the input")?;
    if query
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("match ")
    {
        insert_cypher_node_filter(query, cursor_byte, selected_kind, key, &value)
    } else {
        insert_native_node_filter(query, cursor_byte, key, &value)
    }
}

fn insert_native_node_filter(
    query: &str,
    cursor_byte: usize,
    key: &str,
    value: &QueryLiteral,
) -> Result<QueryInsertion> {
    let trimmed_start = query.len() - query.trim_start().len();
    let open = query[trimmed_start..]
        .find('(')
        .map(|idx| trimmed_start + idx)
        .context("native query is missing an argument list")?;
    let close = find_matching_delimiter(query, open, '(', ')')
        .context("native query is missing a closing parenthesis")?;
    let function = query[trimmed_start..open].trim();
    if !function.eq_ignore_ascii_case("nodes") {
        bail!("click-to-insert filters require nodes(...) or MATCH");
    }
    if cursor_byte <= open || cursor_byte > close {
        bail!("place the query cursor inside nodes(...)");
    }
    if !is_outside_quotes(query, cursor_byte) {
        bail!("query cursor is inside a quoted value");
    }

    let left = &query[open + 1..cursor_byte];
    let right = &query[cursor_byte..close];
    let left_trimmed = left.trim_end();
    let right_trimmed = right.trim_start();
    let left_boundary = left_trimmed.is_empty()
        || left_trimmed.ends_with(',')
        || right_trimmed.starts_with(',')
        || right_trimmed.is_empty();
    let right_boundary = right_trimmed.is_empty()
        || right_trimmed.starts_with(',')
        || left_trimmed.ends_with(',')
        || left_trimmed.is_empty();
    if !left_boundary || !right_boundary {
        bail!("place the query cursor between complete predicates");
    }

    let predicate = format!(
        "{}={}",
        key.trim().to_ascii_lowercase(),
        render_native_literal(value)
    );
    let prefix = if left_trimmed.is_empty() {
        ""
    } else if left_trimmed.ends_with(',') {
        if left.chars().next_back().is_some_and(char::is_whitespace) {
            ""
        } else {
            " "
        }
    } else {
        ", "
    };
    let suffix = if right_trimmed.is_empty() || right_trimmed.starts_with(',') {
        ""
    } else {
        ", "
    };
    let insertion = format!("{prefix}{predicate}{suffix}");
    let mut updated = query.to_owned();
    updated.insert_str(cursor_byte, &insertion);
    let cursor_byte = cursor_byte + prefix.len() + predicate.len();
    Ok(QueryInsertion {
        cursor: updated[..cursor_byte].chars().count(),
        query: updated,
    })
}

fn insert_cypher_node_filter(
    query: &str,
    cursor_byte: usize,
    selected_kind: NodeKind,
    key: &str,
    value: &QueryLiteral,
) -> Result<QueryInsertion> {
    let parsed = parse_cypher_query(query)?;
    let patterns = cypher_node_patterns(&parsed.pattern);
    let mut all_variables = Vec::new();
    let mut kind_variables = Vec::new();
    for pattern in patterns {
        if let Some(variable) = pattern.variable.as_deref() {
            if !all_variables
                .iter()
                .any(|found: &&str| found.eq_ignore_ascii_case(variable))
            {
                all_variables.push(variable);
            }
            if pattern.kind == Some(selected_kind)
                && !kind_variables
                    .iter()
                    .any(|found: &&str| found.eq_ignore_ascii_case(variable))
            {
                kind_variables.push(variable);
            }
        }
    }
    let variable = if kind_variables.len() == 1 {
        kind_variables[0]
    } else if all_variables.len() == 1 {
        all_variables[0]
    } else if all_variables.is_empty() {
        bail!("Cypher filter insertion requires a named node variable");
    } else {
        bail!("Cypher filter insertion is ambiguous; select a query with one matching variable");
    };
    let field = if is_identifier(key) {
        key.to_ascii_lowercase()
    } else {
        format!("`{}`", key.replace('`', "``"))
    };
    let predicate = format!("{variable}.{field} = {}", render_cypher_literal(value));

    let return_idx =
        find_keyword_outside_quotes(query, "RETURN", 0).context("Cypher subset requires RETURN")?;
    let where_idx = find_keyword_outside_quotes(query, "WHERE", 0).filter(|idx| *idx < return_idx);
    let (insert_at, insertion, predicate_offset) = if let Some(where_idx) = where_idx {
        let where_start = keyword_end(query, where_idx, "WHERE")?;
        if cursor_byte >= where_start
            && cursor_byte <= return_idx
            && is_outside_quotes(query, cursor_byte)
            && cypher_cursor_is_predicate_boundary(query, cursor_byte, where_start, return_idx)
        {
            let left_has = !query[where_start..cursor_byte].trim().is_empty();
            let right_has = !query[cursor_byte..return_idx].trim().is_empty();
            let prefix = if left_has { " AND " } else { " " };
            let suffix = if right_has { " AND " } else { " " };
            (
                cursor_byte,
                format!("{prefix}{predicate}{suffix}"),
                prefix.len(),
            )
        } else {
            let trimmed_end = query[..return_idx].trim_end().len();
            (trimmed_end, format!(" AND {predicate}"), " AND ".len())
        }
    } else {
        let trimmed_end = query[..return_idx].trim_end().len();
        (trimmed_end, format!(" WHERE {predicate}"), " WHERE ".len())
    };
    let mut updated = query.to_owned();
    updated.insert_str(insert_at, &insertion);
    let cursor_byte = insert_at + predicate_offset + predicate.len();
    Ok(QueryInsertion {
        cursor: updated[..cursor_byte].chars().count(),
        query: updated,
    })
}

fn cypher_node_patterns(pattern: &CypherMatch) -> Vec<&CypherNodePattern> {
    match pattern {
        CypherMatch::Node(node) => vec![node],
        CypherMatch::Edge(edge) | CypherMatch::Path(edge) => vec![&edge.start, &edge.end],
    }
}

fn cypher_cursor_is_predicate_boundary(
    query: &str,
    cursor: usize,
    where_start: usize,
    return_idx: usize,
) -> bool {
    let left = query[where_start..cursor].trim_end();
    let right = query[cursor..return_idx].trim_start();
    left.is_empty() || right.is_empty()
}

fn render_native_literal(value: &QueryLiteral) -> String {
    match value {
        QueryLiteral::String(value) => {
            format!("\"{}\"", escape_quoted(value, '"'))
        }
        QueryLiteral::Bool(value) => value.to_string(),
        QueryLiteral::Number(value) => value.clone(),
    }
}

fn render_cypher_literal(value: &QueryLiteral) -> String {
    match value {
        QueryLiteral::String(value) => {
            format!("'{}'", escape_quoted(value, '\''))
        }
        QueryLiteral::Bool(value) => value.to_string(),
        QueryLiteral::Number(value) => value.clone(),
    }
}

fn escape_quoted(value: &str, quote: char) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\\' || ch == quote {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn char_to_byte_index(value: &str, cursor: usize) -> Option<usize> {
    if cursor == value.chars().count() {
        return Some(value.len());
    }
    value.char_indices().nth(cursor).map(|(idx, _)| idx)
}

fn parse_function(query: &str) -> Result<(String, String)> {
    PestQueryParser::parse(Rule::query, query).context("invalid ABH query syntax")?;
    let trimmed = query.trim();
    let open = trimmed
        .find('(')
        .ok_or_else(|| anyhow::anyhow!("missing query argument list"))?;
    let close = trimmed
        .rfind(')')
        .ok_or_else(|| anyhow::anyhow!("missing closing parenthesis"))?;
    let function = trimmed[..open].trim().to_ascii_lowercase();
    let args = trimmed[open + 1..close].trim().to_owned();
    Ok((function, args))
}

fn execute_nodes(graph: &Graph, args: &str) -> Result<Vec<NodeId>> {
    let predicates = parse_predicates(args)?;
    validate_native_node_predicates(&predicates)?;
    let limit = predicate_value(&predicates, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(usize::MAX);
    let mut results = Vec::new();
    for node in &graph.nodes {
        if node_matches(graph, node.id, &predicates)? {
            results.push(node.id);
            if results.len() >= limit {
                break;
            }
        }
    }
    Ok(results)
}

fn execute_edges(graph: &Graph, args: &str) -> Result<Vec<EdgeId>> {
    let predicates = parse_predicates(args)?;
    reject_node_only_operators(&predicates, "edges")?;
    let allowed_kinds = edge_kind_predicate(&predicates)?;
    let limit = predicate_value(&predicates, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(usize::MAX);
    let mut results = Vec::new();
    for edge in &graph.edges {
        if let Some(kinds) = &allowed_kinds {
            if !kinds.contains(&edge.kind) {
                continue;
            }
        }
        if let Some(src) =
            predicate_value(&predicates, "src").or_else(|| predicate_value(&predicates, "from"))
        {
            if graph.resolve_node(src) != Some(edge.src) {
                continue;
            }
        }
        if let Some(dst) =
            predicate_value(&predicates, "dst").or_else(|| predicate_value(&predicates, "to"))
        {
            if graph.resolve_node(dst) != Some(edge.dst) {
                continue;
            }
        }
        results.push(edge.id);
        if results.len() >= limit {
            break;
        }
    }
    Ok(results)
}

fn execute_path(graph: &Graph, args: &str) -> Result<Vec<PathResult>> {
    let predicates = parse_predicates(args)?;
    reject_node_only_operators(&predicates, "path")?;
    let from = predicate_value(&predicates, "from").context("path query requires from=...")?;
    let to = predicate_value(&predicates, "to").context("path query requires to=...")?;
    let starts = resolve_selector(graph, from)?;
    let targets = resolve_selector(graph, to)?;
    let profile = predicate_value(&predicates, "edges")
        .map(EdgeProfile::from_str)
        .transpose()?
        .unwrap_or(EdgeProfile::Attack);
    let max_depth = predicate_value(&predicates, "max_depth")
        .or_else(|| predicate_value(&predicates, "max-depth"))
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(8);
    let limit = predicate_value(&predicates, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(10);
    Ok(shortest_paths(
        graph,
        &starts,
        &targets,
        PathOptions {
            profile,
            max_depth,
            limit,
        },
    ))
}

fn node_matches(graph: &Graph, node_id: NodeId, predicates: &[Predicate]) -> Result<bool> {
    let Some(node) = graph.node(node_id) else {
        return Ok(false);
    };
    for predicate in predicates {
        if predicate.key.eq_ignore_ascii_case("limit") {
            continue;
        }
        if predicate.key.eq_ignore_ascii_case("kind") {
            if predicate.value == "*" {
                continue;
            }
            if predicate.op == PredicateOp::In {
                let kinds = parse_list(&predicate.value)
                    .into_iter()
                    .map(|item| NodeKind::from_str(&item))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                if !kinds.contains(&node.kind) {
                    return Ok(false);
                }
            } else if predicate.op == PredicateOp::Contains {
                if !node
                    .kind
                    .as_str()
                    .to_ascii_lowercase()
                    .contains(&predicate.value.to_ascii_lowercase())
                {
                    return Ok(false);
                }
            } else if NodeKind::from_str(&predicate.value)? != node.kind {
                return Ok(false);
            }
            continue;
        }
        if predicate.op.is_numeric_comparison() {
            let expected = parse_numeric_value(&predicate.value)?;
            let Some(actual) = native_node_numeric_field(graph, node_id, &predicate.key) else {
                return Ok(false);
            };
            if !numeric_predicate_matches(actual, predicate.op, expected) {
                return Ok(false);
            }
            continue;
        }
        let expected = predicate.value.to_ascii_lowercase();
        if predicate.op != PredicateOp::Contains && (expected == "true" || expected == "false") {
            let expected_bool = expected == "true";
            if node_bool(graph, node_id, &predicate.key) != Some(expected_bool) {
                return Ok(false);
            }
            continue;
        }
        let Some(actual) = native_node_field(graph, node_id, &predicate.key) else {
            return Ok(false);
        };
        let matches = match predicate.op {
            PredicateOp::Contains => actual
                .to_ascii_lowercase()
                .contains(&predicate.value.to_ascii_lowercase()),
            PredicateOp::Eq => actual == predicate.value,
            PredicateOp::In => false,
            PredicateOp::GreaterThan
            | PredicateOp::LessThan
            | PredicateOp::GreaterThanOrEqual
            | PredicateOp::LessThanOrEqual => unreachable!("numeric predicates handled above"),
        };
        if !matches {
            return Ok(false);
        }
    }
    Ok(true)
}

fn validate_native_node_predicates(predicates: &[Predicate]) -> Result<()> {
    for predicate in predicates {
        if predicate.key.eq_ignore_ascii_case("limit")
            && (predicate.op == PredicateOp::Contains || predicate.op.is_numeric_comparison())
        {
            bail!(
                "limit does not support {}",
                predicate_operator(&predicate.op)
            );
        }
        if predicate.key.eq_ignore_ascii_case("kind") && predicate.op.is_numeric_comparison() {
            bail!(
                "kind does not support {}",
                predicate_operator(&predicate.op)
            );
        }
        if predicate.op.is_numeric_comparison() {
            parse_numeric_value(&predicate.value).with_context(|| {
                format!("invalid numeric comparison value for {}", predicate.key)
            })?;
        }
    }
    Ok(())
}

fn reject_node_only_operators(predicates: &[Predicate], function: &str) -> Result<()> {
    if let Some(predicate) = predicates.iter().find(|predicate| {
        predicate.op == PredicateOp::Contains || predicate.op.is_numeric_comparison()
    }) {
        bail!(
            "{function} predicates do not support {} (field: {})",
            predicate_operator(&predicate.op),
            predicate.key,
        );
    }
    Ok(())
}

fn predicate_operator(op: &PredicateOp) -> &'static str {
    match op {
        PredicateOp::Eq => "=",
        PredicateOp::In => "in",
        PredicateOp::Contains => "~=",
        PredicateOp::GreaterThan => ">",
        PredicateOp::LessThan => "<",
        PredicateOp::GreaterThanOrEqual => ">=",
        PredicateOp::LessThanOrEqual => "<=",
    }
}

fn native_node_field(graph: &Graph, node_id: NodeId, field: &str) -> Option<String> {
    let node = graph.node(node_id)?;
    match field.to_ascii_lowercase().as_str() {
        "id" => Some(node_id.to_string()),
        "name" => Some(graph.str(node.primary_name).to_owned()),
        "kind" | "label" | "type" => Some(node.kind.as_str().to_owned()),
        "objectid" | "object_id" | "objectidentifier" | "objectguid" => {
            node.object_id.map(|id| graph.str(id).to_owned())
        }
        "sid" | "objectsid" => node.sid.map(|id| graph.str(id).to_owned()),
        "distinguishedname" | "distinguished_name" | "dn" => {
            node.distinguished_name.map(|id| graph.str(id).to_owned())
        }
        "enabled"
        | "owned"
        | "highvalue"
        | "high_value"
        | "tier0"
        | "tierzero"
        | "tier_zero"
        | "hasspn"
        | "kerberoastable"
        | "dontreqpreauth"
        | "asrep_roastable"
        | "asreproastable"
        | "haslaps"
        | "laps"
        | "isdc"
        | "domaincontroller"
        | "isaclprotected"
        | "aclinheritancedenied"
        | "deleted"
        | "isdeleted" => node_bool(graph, node_id, field).map(|value| value.to_string()),
        _ => node_property_ci(graph, node_id, field).map(|value| graph.property_as_string(value)),
    }
}

fn node_property_ci<'a>(
    graph: &'a Graph,
    node_id: NodeId,
    field: &str,
) -> Option<&'a PropertyValue> {
    graph.node_property_ci(node_id, field)
}

fn native_node_numeric_field(graph: &Graph, node_id: NodeId, field: &str) -> Option<NumericValue> {
    if field.eq_ignore_ascii_case("id") {
        return Some(NumericValue::Unsigned(node_id.into()));
    }
    property_numeric_value(graph, node_property_ci(graph, node_id, field)?)
}

fn property_numeric_value(graph: &Graph, value: &PropertyValue) -> Option<NumericValue> {
    match value {
        PropertyValue::I64(value) => Some(NumericValue::Signed((*value).into())),
        PropertyValue::U64(value) => Some(NumericValue::Unsigned((*value).into())),
        PropertyValue::F64(value) if value.is_finite() => Some(NumericValue::Float(*value)),
        PropertyValue::String(value) => parse_numeric_value(graph.str(*value)).ok(),
        PropertyValue::Bool(_) | PropertyValue::F64(_) => None,
    }
}

fn parse_numeric_value(value: &str) -> Result<NumericValue> {
    let value = value.trim();
    if value.is_empty() {
        bail!("numeric value is empty");
    }
    if value.chars().any(|ch| matches!(ch, '.' | 'e' | 'E')) {
        let parsed = value
            .parse::<f64>()
            .with_context(|| format!("invalid numeric value: {value}"))?;
        if !parsed.is_finite() {
            bail!("numeric value must be finite: {value}");
        }
        return Ok(NumericValue::Float(parsed));
    }
    if value.starts_with('-') || value.starts_with('+') {
        return value
            .parse::<i128>()
            .map(NumericValue::Signed)
            .with_context(|| format!("invalid integer value: {value}"));
    }
    if let Ok(parsed) = value.parse::<u128>() {
        return Ok(NumericValue::Unsigned(parsed));
    }
    if let Ok(parsed) = value.parse::<i128>() {
        return Ok(NumericValue::Signed(parsed));
    }
    let parsed = value
        .parse::<f64>()
        .with_context(|| format!("invalid numeric value: {value}"))?;
    if !parsed.is_finite() {
        bail!("numeric value must be finite: {value}");
    }
    Ok(NumericValue::Float(parsed))
}

fn numeric_predicate_matches(
    actual: NumericValue,
    op: PredicateOp,
    expected: NumericValue,
) -> bool {
    let Some(ordering) = numeric_value_cmp(actual, expected) else {
        return false;
    };
    match op {
        PredicateOp::GreaterThan => ordering == Ordering::Greater,
        PredicateOp::LessThan => ordering == Ordering::Less,
        PredicateOp::GreaterThanOrEqual => ordering != Ordering::Less,
        PredicateOp::LessThanOrEqual => ordering != Ordering::Greater,
        _ => false,
    }
}

fn numeric_value_cmp(left: NumericValue, right: NumericValue) -> Option<Ordering> {
    match (left, right) {
        (NumericValue::Signed(left), NumericValue::Signed(right)) => Some(left.cmp(&right)),
        (NumericValue::Unsigned(left), NumericValue::Unsigned(right)) => Some(left.cmp(&right)),
        (NumericValue::Signed(left), NumericValue::Unsigned(right)) => {
            if left < 0 {
                Some(Ordering::Less)
            } else {
                Some((left as u128).cmp(&right))
            }
        }
        (NumericValue::Unsigned(left), NumericValue::Signed(right)) => {
            if right < 0 {
                Some(Ordering::Greater)
            } else {
                Some(left.cmp(&(right as u128)))
            }
        }
        (left, right) => numeric_value_as_f64(left).partial_cmp(&numeric_value_as_f64(right)),
    }
}

fn numeric_value_as_f64(value: NumericValue) -> f64 {
    match value {
        NumericValue::Signed(value) => value as f64,
        NumericValue::Unsigned(value) => value as f64,
        NumericValue::Float(value) => value,
    }
}

fn node_bool(graph: &Graph, node_id: NodeId, key: &str) -> Option<bool> {
    let node = graph.node(node_id)?;
    match key.to_ascii_lowercase().as_str() {
        "enabled" if matches!(node.kind, NodeKind::User | NodeKind::Computer) => {
            graph.node_enabled(node_id)
        }
        "owned" => known_node_bool(
            graph,
            node_id,
            &["owned"],
            node.flags.contains(NodeFlags::OWNED),
        ),
        "highvalue" | "high_value" => {
            let effective = graph.has_effective_bitmap(node_id, "high_value")
                || graph.has_effective_bitmap(node_id, "tier_zero");
            if effective {
                Some(true)
            } else {
                known_node_bool(graph, node_id, &["highvalue", "high_value"], false)
            }
        }
        "tier0" | "tierzero" | "tier_zero" => {
            let effective = graph.has_effective_bitmap(node_id, "tier_zero");
            if effective {
                Some(true)
            } else {
                known_node_bool(graph, node_id, &["tier0", "tierzero", "tier_zero"], false)
            }
        }
        "hasspn" | "kerberoastable" if node.kind == NodeKind::User => known_node_bool(
            graph,
            node_id,
            &["hasspn", "kerberoastable"],
            node.flags.contains(NodeFlags::KERBEROASTABLE),
        ),
        "dontreqpreauth" | "asrep_roastable" if node.kind == NodeKind::User => known_node_bool(
            graph,
            node_id,
            &["dontreqpreauth", "asrep_roastable", "asreproastable"],
            node.flags.contains(NodeFlags::ASREP_ROASTABLE),
        ),
        "asreproastable" if node.kind == NodeKind::User => known_node_bool(
            graph,
            node_id,
            &["dontreqpreauth", "asrep_roastable", "asreproastable"],
            node.flags.contains(NodeFlags::ASREP_ROASTABLE),
        ),
        "haslaps" | "laps" if node.kind == NodeKind::Computer => known_node_bool(
            graph,
            node_id,
            &["haslaps", "laps"],
            node.flags.contains(NodeFlags::LAPS),
        ),
        "isdc" | "domaincontroller" if node.kind == NodeKind::Computer => {
            let effective = graph.is_effective_domain_controller(node_id);
            if effective {
                Some(true)
            } else {
                known_node_bool(graph, node_id, &["isdc", "domaincontroller"], false)
            }
        }
        "isaclprotected" | "aclinheritancedenied" => known_node_bool(
            graph,
            node_id,
            &["isaclprotected", "aclinheritancedenied"],
            node.flags.contains(NodeFlags::ACL_PROTECTED),
        ),
        "deleted" | "isdeleted" => known_node_bool(
            graph,
            node_id,
            &["deleted", "isdeleted"],
            node.flags.contains(NodeFlags::DELETED),
        ),
        _ => graph.property_as_bool(graph.node_property_ci(node_id, key)?),
    }
}

fn known_node_bool(
    graph: &Graph,
    node_id: NodeId,
    aliases: &[&str],
    fallback: bool,
) -> Option<bool> {
    for alias in aliases {
        if let Some(value) = graph.node_property_ci(node_id, alias) {
            return graph.property_as_bool(value);
        }
    }
    Some(fallback)
}

fn cypher_node_bool(graph: &Graph, node_id: NodeId, key: &str) -> Option<bool> {
    node_bool(graph, node_id, key)
}

fn edge_kind_predicate(predicates: &[Predicate]) -> Result<Option<Vec<EdgeKind>>> {
    let Some(predicate) = predicates
        .iter()
        .find(|predicate| predicate.key.eq_ignore_ascii_case("kind"))
    else {
        return Ok(None);
    };
    if predicate.value == "*" {
        return Ok(None);
    }
    if predicate.op == PredicateOp::In {
        Ok(Some(
            parse_list(&predicate.value)
                .into_iter()
                .map(|item| EdgeKind::from_str(&item))
                .collect::<std::result::Result<Vec<_>, _>>()?,
        ))
    } else {
        Ok(Some(vec![EdgeKind::from_str(&predicate.value)?]))
    }
}

fn resolve_selector(graph: &Graph, selector: &str) -> Result<Vec<NodeId>> {
    let selector = selector.trim();
    if selector.eq_ignore_ascii_case("owned()") {
        return Ok(graph.bitmap("owned").iter().collect());
    }
    if selector.eq_ignore_ascii_case("tier0()") || selector.eq_ignore_ascii_case("tier_zero()") {
        return Ok(graph.bitmap("tier_zero").iter().collect());
    }
    for prefix in ["node", "group"] {
        let call = format!("{prefix}(");
        if selector.to_ascii_lowercase().starts_with(&call) && selector.ends_with(')') {
            let inner = selector[call.len()..selector.len() - 1].trim();
            let value = unquote(inner);
            return Ok(graph.resolve_nodes(&value));
        }
    }
    Ok(graph.resolve_nodes(&unquote(selector)))
}

fn parse_predicates(args: &str) -> Result<Vec<Predicate>> {
    if args.trim().is_empty() {
        return Ok(Vec::new());
    }
    split_top_level(args, ',')
        .into_iter()
        .map(|part| parse_predicate(&part))
        .collect()
}

fn parse_predicate(value: &str) -> Result<Predicate> {
    let value = value.trim();
    if let Some((key, rest)) = split_once_keyword(value, " in ") {
        return Ok(Predicate {
            key: key.trim().to_ascii_lowercase(),
            op: PredicateOp::In,
            value: rest.trim().to_owned(),
        });
    }
    if let Some(idx) = find_operator_outside_quotes(value, "~=") {
        let key = value[..idx].trim();
        if key.is_empty() {
            bail!("invalid predicate: {value}");
        }
        return Ok(Predicate {
            key: key.to_ascii_lowercase(),
            op: PredicateOp::Contains,
            value: unquote(value[idx + 2..].trim()),
        });
    }
    for (operator, op) in [
        (">=", PredicateOp::GreaterThanOrEqual),
        ("<=", PredicateOp::LessThanOrEqual),
        (">", PredicateOp::GreaterThan),
        ("<", PredicateOp::LessThan),
    ] {
        if let Some(idx) = find_operator_outside_quotes(value, operator) {
            let key = value[..idx].trim();
            let rest = value[idx + operator.len()..].trim();
            if key.is_empty() || rest.is_empty() {
                bail!("invalid predicate: {value}");
            }
            return Ok(Predicate {
                key: key.to_ascii_lowercase(),
                op,
                value: unquote(rest),
            });
        }
    }
    let Some(idx) = find_top_level_char(value, '=') else {
        bail!("invalid predicate: {value}");
    };
    let key = value[..idx].trim();
    let rest = value[idx + 1..].trim();
    if key.is_empty() {
        bail!("invalid predicate: {value}");
    }
    Ok(Predicate {
        key: key.trim().to_ascii_lowercase(),
        op: PredicateOp::Eq,
        value: unquote(rest),
    })
}

fn predicate_value<'a>(predicates: &'a [Predicate], key: &str) -> Option<&'a str> {
    predicates
        .iter()
        .find(|predicate| predicate.key.eq_ignore_ascii_case(key))
        .map(|predicate| predicate.value.as_str())
}

fn parse_list(value: &str) -> Vec<String> {
    let trimmed = value.trim().trim_start_matches('[').trim_end_matches(']');
    split_top_level(trimmed, ',')
        .into_iter()
        .map(|item| unquote(item.trim()))
        .filter(|item| !item.is_empty())
        .collect()
}

fn split_once_keyword<'a>(value: &'a str, keyword: &str) -> Option<(&'a str, &'a str)> {
    let lower = value.to_ascii_lowercase();
    let keyword = keyword.to_ascii_lowercase();
    let idx = lower.find(&keyword)?;
    Some((&value[..idx], &value[idx + keyword.len()..]))
}

fn split_top_level(value: &str, separator: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quote = None;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut escaped = false;
    for (idx, ch) in value.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            c if c == separator && bracket_depth == 0 && paren_depth == 0 => {
                parts.push(value[start..idx].trim().to_owned());
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(value[start..].trim().to_owned());
    parts
}

fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let first = trimmed.as_bytes()[0] as char;
        let last = trimmed.as_bytes()[trimmed.len() - 1] as char;
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            let mut out = String::new();
            let mut escaped = false;
            for ch in trimmed[1..trimmed.len() - 1].chars() {
                if escaped {
                    out.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else {
                    out.push(ch);
                }
            }
            if escaped {
                out.push('\\');
            }
            return out;
        }
    }
    trimmed.to_owned()
}

#[derive(Debug, Clone)]
struct CypherQuery {
    pattern: CypherMatch,
    predicates: Vec<CypherPredicate>,
    returns: Vec<CypherReturnItem>,
    limit: Option<usize>,
}

#[derive(Debug, Clone)]
enum CypherMatch {
    Node(CypherNodePattern),
    Edge(CypherEdgePattern),
    Path(CypherEdgePattern),
}

#[derive(Debug, Clone)]
struct CypherNodePattern {
    variable: Option<String>,
    kind: Option<NodeKind>,
    properties: Vec<(String, CypherValue)>,
}

#[derive(Debug, Clone)]
struct CypherEdgePattern {
    path_variable: Option<String>,
    start: CypherNodePattern,
    edge_variable: Option<String>,
    edge_kinds: Option<Vec<EdgeKind>>,
    end: CypherNodePattern,
    min_depth: usize,
    max_depth: usize,
    shortest: bool,
}

#[derive(Debug, Clone)]
enum CypherPredicate {
    All(Vec<CypherPredicate>),
    Any(Vec<CypherPredicate>),
    Not(Box<CypherPredicate>),
    Field {
        field: CypherFieldRef,
        op: CypherOp,
        value: CypherValue,
    },
    Label {
        variable: String,
        kind: NodeKind,
    },
    VariableCompare {
        left: String,
        right: String,
        equals: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CypherFieldRef {
    Variable {
        variable: String,
        field: String,
    },
    PathNode {
        path_variable: String,
        index: usize,
        field: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CypherReturnItem {
    Variable(String),
    Property { variable: String, field: String },
    Nodes,
    Edges,
    Paths,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CypherOp {
    Eq,
    NotEq,
    GreaterThan,
    LessThan,
    GreaterThanOrEqual,
    LessThanOrEqual,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    IsNull,
    IsNotNull,
}

#[derive(Debug, Clone, PartialEq)]
enum CypherValue {
    String(String),
    Bool(bool),
    Number(NumericValue),
}

#[derive(Debug, Clone, PartialEq)]
enum CypherResolvedValue {
    String(String),
    Bool(bool),
    Number(NumericValue),
}

#[derive(Debug, Clone)]
struct PathState {
    nodes: Vec<NodeId>,
    edges: Vec<EdgeId>,
}

fn execute_cypher(graph: &Graph, query: &str) -> Result<QueryResult> {
    let query = parse_cypher_query(query)?;
    match &query.pattern {
        CypherMatch::Node(pattern) => execute_cypher_nodes(graph, pattern, &query),
        CypherMatch::Edge(pattern) => execute_cypher_edges(graph, pattern, &query),
        CypherMatch::Path(pattern) => execute_cypher_paths(graph, pattern, &query),
    }
}

fn parse_cypher_query(query: &str) -> Result<CypherQuery> {
    let query = query.trim().trim_end_matches(';').trim();
    if !starts_with_keyword(query, "MATCH") {
        bail!("Cypher subset query must start with MATCH");
    }
    let return_idx =
        find_keyword_outside_quotes(query, "RETURN", 0).context("Cypher subset requires RETURN")?;
    let where_idx = find_keyword_outside_quotes(query, "WHERE", 0).filter(|idx| *idx < return_idx);
    let limit_idx =
        find_keyword_outside_quotes(query, "LIMIT", return_idx).filter(|idx| *idx > return_idx);

    let match_start = keyword_end(query, 0, "MATCH")?;
    let match_end = where_idx.unwrap_or(return_idx);
    let match_expr = query[match_start..match_end].trim();
    let where_expr = where_idx.map(|idx| {
        let start = keyword_end(query, idx, "WHERE").unwrap_or(idx + "WHERE".len());
        query[start..return_idx].trim()
    });
    let return_start = keyword_end(query, return_idx, "RETURN")?;
    let return_end = limit_idx.unwrap_or(query.len());
    let return_expr = query[return_start..return_end].trim();
    let limit = limit_idx
        .map(|idx| {
            let start = keyword_end(query, idx, "LIMIT").unwrap_or(idx + "LIMIT".len());
            query[start..]
                .trim()
                .parse::<usize>()
                .context("invalid Cypher LIMIT value")
        })
        .transpose()?;

    let pattern = parse_cypher_match(match_expr)?;
    let predicates = where_expr
        .filter(|value| !value.is_empty())
        .map(parse_cypher_where)
        .transpose()?
        .unwrap_or_default();
    let returns = split_top_level(return_expr, ',')
        .into_iter()
        .filter(|item| !item.trim().is_empty())
        .map(|item| parse_cypher_return_item(&item))
        .collect::<Result<Vec<_>>>()?;
    if returns.is_empty() {
        bail!("Cypher subset requires at least one RETURN item");
    }
    Ok(CypherQuery {
        pattern,
        predicates,
        returns,
        limit,
    })
}

fn parse_cypher_return_item(value: &str) -> Result<CypherReturnItem> {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    match lower.as_str() {
        "node" | "nodes" => return Ok(CypherReturnItem::Nodes),
        "edge" | "edges" => return Ok(CypherReturnItem::Edges),
        "path" | "paths" => return Ok(CypherReturnItem::Paths),
        _ => {}
    }
    if let Some((variable, field)) = value.split_once('.') {
        let variable = variable.trim();
        if !is_identifier(variable) {
            bail!("invalid Cypher RETURN variable: {value}");
        }
        let field = field.trim().trim_matches('`');
        if field.is_empty() {
            bail!("invalid Cypher RETURN property: {value}");
        }
        return Ok(CypherReturnItem::Property {
            variable: variable.to_ascii_lowercase(),
            field: field.to_ascii_lowercase(),
        });
    }
    if is_identifier(value) {
        Ok(CypherReturnItem::Variable(value.to_ascii_lowercase()))
    } else {
        bail!("unsupported Cypher RETURN item: {value}")
    }
}

fn parse_cypher_match(value: &str) -> Result<CypherMatch> {
    let (path_variable, body) = split_cypher_assignment(value);
    let body = strip_cypher_wrapping_parens(body.trim());
    let lower = body.to_ascii_lowercase();
    if lower.starts_with("shortestpath(") && body.ends_with(')') {
        let open = body.find('(').unwrap_or("shortestPath".len());
        let inner = &body[open + 1..body.len() - 1];
        let mut pattern = parse_cypher_edge_pattern(inner, path_variable)?;
        pattern.shortest = true;
        return Ok(CypherMatch::Path(pattern));
    }
    if body.contains("-[") {
        let pattern = parse_cypher_edge_pattern(body, path_variable)?;
        if pattern.min_depth == 1 && pattern.max_depth == 1 && pattern.path_variable.is_none() {
            Ok(CypherMatch::Edge(pattern))
        } else {
            Ok(CypherMatch::Path(pattern))
        }
    } else {
        Ok(CypherMatch::Node(parse_cypher_node_pattern(body)?))
    }
}

fn split_cypher_assignment(value: &str) -> (Option<String>, &str) {
    let Some(idx) = find_top_level_char(value, '=') else {
        return (None, value);
    };
    let left = value[..idx].trim();
    if is_identifier(left) {
        (Some(left.to_owned()), &value[idx + 1..])
    } else {
        (None, value)
    }
}

fn parse_cypher_node_pattern(value: &str) -> Result<CypherNodePattern> {
    let value = value.trim();
    if !value.starts_with('(') || !value.ends_with(')') {
        bail!("unsupported Cypher node pattern: {value}");
    }
    let inner = value[1..value.len() - 1].trim();
    let (header, properties) = parse_cypher_node_inner(inner)?;
    let (variable, kind) = if let Some((variable, label)) = header.split_once(':') {
        let variable = optional_identifier(variable.trim())?;
        let label = label
            .split(':')
            .next()
            .unwrap_or(label)
            .trim()
            .trim_matches('`');
        let kind = if label.is_empty() {
            None
        } else {
            Some(NodeKind::from_str(label)?)
        };
        (variable, kind)
    } else {
        (optional_identifier(header.trim())?, None)
    };
    Ok(CypherNodePattern {
        variable,
        kind,
        properties,
    })
}

fn parse_cypher_node_inner(value: &str) -> Result<(&str, Vec<(String, CypherValue)>)> {
    let Some(open) = value.find('{') else {
        return Ok((value, Vec::new()));
    };
    let close = find_matching_delimiter(value, open, '{', '}')
        .context("Cypher node property map has unterminated braces")?;
    let header = value[..open].trim();
    let prop_text = value[open + 1..close].trim();
    if !value[close + 1..].trim().is_empty() {
        bail!(
            "unsupported Cypher node pattern suffix: {}",
            &value[close + 1..]
        );
    }
    let mut properties = Vec::new();
    for item in split_top_level(prop_text, ',') {
        if item.trim().is_empty() {
            continue;
        }
        let Some(idx) = find_top_level_char(&item, ':') else {
            bail!("invalid Cypher node property predicate: {item}");
        };
        let key = item[..idx].trim().trim_matches('`');
        if key.is_empty() {
            bail!("invalid Cypher node property key: {item}");
        }
        properties.push((
            key.to_ascii_lowercase(),
            parse_cypher_value(item[idx + 1..].trim()),
        ));
    }
    Ok((header, properties))
}

fn parse_cypher_edge_pattern(
    value: &str,
    path_variable: Option<String>,
) -> Result<CypherEdgePattern> {
    let value = strip_cypher_wrapping_parens(value.trim());
    let start_open = value
        .find('(')
        .ok_or_else(|| anyhow::anyhow!("Cypher edge pattern missing start node"))?;
    let start_close = find_matching_delimiter(value, start_open, '(', ')')
        .context("Cypher edge pattern has unterminated start node")?;
    let left = parse_cypher_node_pattern(&value[start_open..=start_close])?;
    let rest = value[start_close + 1..].trim_start();
    let reverse = if rest.starts_with("<-[") {
        true
    } else if rest.starts_with("-[") {
        false
    } else {
        bail!("Cypher subset supports directed -[...]-> and <-[...]- edge patterns");
    };
    let relationship = if reverse { &rest[1..] } else { rest };
    if !relationship.starts_with("-[") {
        bail!("Cypher edge pattern missing relationship");
    }
    let edge_open = relationship
        .find('[')
        .ok_or_else(|| anyhow::anyhow!("Cypher edge pattern missing relationship"))?;
    let edge_close = find_matching_delimiter(relationship, edge_open, '[', ']')
        .context("Cypher edge pattern has unterminated relationship")?;
    let (edge_variable, edge_kinds, min_depth, max_depth) =
        parse_cypher_edge_body(&relationship[edge_open + 1..edge_close])?;
    let after_edge = relationship[edge_close + 1..].trim_start();
    let target = if reverse {
        if !after_edge.starts_with('-') {
            bail!("Cypher reverse edge pattern must end with -");
        }
        after_edge[1..].trim_start()
    } else {
        if !after_edge.starts_with("->") {
            bail!("Cypher subset supports directed outgoing paths only");
        }
        after_edge[2..].trim_start()
    };
    let target_open = target
        .find('(')
        .ok_or_else(|| anyhow::anyhow!("Cypher edge pattern missing target node"))?;
    let target_close = find_matching_delimiter(target, target_open, '(', ')')
        .context("Cypher edge pattern has unterminated target node")?;
    let right = parse_cypher_node_pattern(&target[target_open..=target_close])?;
    let (start, end) = if reverse {
        (right, left)
    } else {
        (left, right)
    };
    Ok(CypherEdgePattern {
        path_variable,
        start,
        edge_variable,
        edge_kinds,
        end,
        min_depth,
        max_depth,
        shortest: false,
    })
}

type CypherEdgeBody = (Option<String>, Option<Vec<EdgeKind>>, usize, usize);

fn parse_cypher_edge_body(value: &str) -> Result<CypherEdgeBody> {
    let value = value.trim();
    if let Some(star) = find_top_level_char(value, '*') {
        let (edge_variable, edge_kinds) = parse_cypher_edge_decl(value[..star].trim())?;
        let (min_depth, max_depth) = parse_cypher_range(value[star + 1..].trim())?;
        Ok((edge_variable, edge_kinds, min_depth, max_depth))
    } else {
        let (edge_variable, edge_kinds) = parse_cypher_edge_decl(value)?;
        Ok((edge_variable, edge_kinds, 1, 1))
    }
}

fn parse_cypher_edge_decl(value: &str) -> Result<(Option<String>, Option<Vec<EdgeKind>>)> {
    let value = value.trim();
    if value.is_empty() {
        return Ok((None, None));
    }
    if let Some((variable, kind)) = value.split_once(':') {
        let variable = optional_identifier(variable.trim())?;
        Ok((variable, parse_cypher_edge_kinds(kind)?))
    } else if value.starts_with(':') {
        Ok((
            None,
            parse_cypher_edge_kinds(value.trim_start_matches(':'))?,
        ))
    } else {
        Ok((optional_identifier(value)?, None))
    }
}

fn parse_cypher_edge_kinds(value: &str) -> Result<Option<Vec<EdgeKind>>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let kinds = split_top_level(value, '|')
        .into_iter()
        .map(|kind| kind.trim().trim_matches('`').to_owned())
        .filter(|kind| !kind.is_empty())
        .map(|kind| EdgeKind::from_str(&kind).map_err(anyhow::Error::from))
        .collect::<Result<Vec<_>>>()?;
    if kinds.is_empty() {
        Ok(None)
    } else {
        Ok(Some(kinds))
    }
}

const CYPHER_OPEN_RANGE_MAX_DEPTH: usize = 64;

fn parse_cypher_range(value: &str) -> Result<(usize, usize)> {
    if value.is_empty() {
        return Ok((1, CYPHER_OPEN_RANGE_MAX_DEPTH));
    }
    if let Some((min, max)) = value.split_once("..") {
        let min = if min.trim().is_empty() {
            1
        } else {
            min.trim()
                .parse::<usize>()
                .context("invalid Cypher variable path minimum depth")?
        };
        let max = if max.trim().is_empty() {
            CYPHER_OPEN_RANGE_MAX_DEPTH
        } else {
            max.trim()
                .parse::<usize>()
                .context("invalid Cypher variable path maximum depth")?
        };
        if min > max {
            bail!("Cypher variable path minimum depth exceeds maximum depth");
        }
        Ok((min, max))
    } else {
        let exact = value
            .parse::<usize>()
            .context("invalid Cypher variable path depth")?;
        Ok((exact, exact))
    }
}

fn parse_cypher_where(value: &str) -> Result<Vec<CypherPredicate>> {
    Ok(vec![parse_cypher_predicate(value)?])
}

fn parse_cypher_predicate(value: &str) -> Result<CypherPredicate> {
    parse_cypher_or(value.trim())
}

fn parse_cypher_or(value: &str) -> Result<CypherPredicate> {
    let value = strip_cypher_predicate_parens(value.trim());
    let or_parts = split_keyword_top_level(value, "OR");
    if or_parts.len() > 1 {
        return Ok(CypherPredicate::Any(
            or_parts
                .into_iter()
                .map(|part| parse_cypher_and(&part))
                .collect::<Result<Vec<_>>>()?,
        ));
    }
    parse_cypher_and(value)
}

fn parse_cypher_and(value: &str) -> Result<CypherPredicate> {
    let value = strip_cypher_predicate_parens(value.trim());
    let and_parts = split_keyword_top_level(value, "AND");
    if and_parts.len() > 1 {
        return Ok(CypherPredicate::All(
            and_parts
                .into_iter()
                .map(|part| parse_cypher_or(&part))
                .collect::<Result<Vec<_>>>()?,
        ));
    }
    parse_cypher_atomic(value)
}

fn parse_cypher_atomic(value: &str) -> Result<CypherPredicate> {
    let value = value.trim();
    if starts_with_keyword(value, "NOT") {
        let inner = value["NOT".len()..].trim_start();
        if inner.is_empty() {
            bail!("Cypher NOT requires a predicate");
        }
        return Ok(CypherPredicate::Not(Box::new(parse_cypher_or(inner)?)));
    }
    if let Some(idx) = find_top_level_char(value, ':') {
        let variable = value[..idx].trim();
        let label = value[idx + 1..].trim().trim_matches('`');
        if is_identifier(variable) && !label.is_empty() {
            let predicate = CypherPredicate::Label {
                variable: variable.to_ascii_lowercase(),
                kind: NodeKind::from_str(label)?,
            };
            return Ok(predicate);
        }
    }
    for (keyword, op) in [
        ("IS NOT NULL", CypherOp::IsNotNull),
        ("IS NULL", CypherOp::IsNull),
    ] {
        if let Some(idx) = find_keyword_outside_quotes(value, keyword, 0) {
            let field = parse_cypher_field_ref(value[..idx].trim())?;
            return Ok(CypherPredicate::Field {
                field,
                op,
                value: CypherValue::String(String::new()),
            });
        }
    }
    for (keyword, op) in [
        ("STARTS WITH", CypherOp::StartsWith),
        ("ENDS WITH", CypherOp::EndsWith),
        ("CONTAINS", CypherOp::Contains),
    ] {
        if let Some(idx) = find_keyword_outside_quotes(value, keyword, 0) {
            let left = value[..idx].trim();
            let right = value[idx + keyword.len()..].trim();
            return Ok(CypherPredicate::Field {
                field: parse_cypher_field_ref(left)?,
                op,
                value: parse_cypher_value(right),
            });
        }
    }
    if let Some(idx) = find_operator_outside_quotes(value, "=~") {
        return Ok(CypherPredicate::Field {
            field: parse_cypher_field_ref(value[..idx].trim())?,
            op: CypherOp::Regex,
            value: parse_cypher_value(value[idx + 2..].trim()),
        });
    }
    for operator in ["<>", "!="] {
        if let Some(idx) = find_operator_outside_quotes(value, operator) {
            return Ok(CypherPredicate::Field {
                field: parse_cypher_field_ref(value[..idx].trim())?,
                op: CypherOp::NotEq,
                value: parse_cypher_value(value[idx + operator.len()..].trim()),
            });
        }
    }
    for (operator, op) in [
        (">=", CypherOp::GreaterThanOrEqual),
        ("<=", CypherOp::LessThanOrEqual),
        (">", CypherOp::GreaterThan),
        ("<", CypherOp::LessThan),
    ] {
        if let Some(idx) = find_operator_outside_quotes(value, operator) {
            let left = value[..idx].trim();
            let right = value[idx + operator.len()..].trim();
            let number = parse_numeric_value(&unquote(right))
                .with_context(|| format!("invalid Cypher numeric comparison value: {right}"))?;
            return Ok(CypherPredicate::Field {
                field: parse_cypher_field_ref(left)?,
                op,
                value: CypherValue::Number(number),
            });
        }
    }
    let Some(idx) = find_top_level_char(value, '=') else {
        bail!("unsupported Cypher WHERE predicate: {value}");
    };
    let left = value[..idx].trim();
    let right = value[idx + 1..].trim();
    if is_identifier(left) && is_identifier(right) {
        return Ok(CypherPredicate::VariableCompare {
            left: left.to_ascii_lowercase(),
            right: right.to_ascii_lowercase(),
            equals: true,
        });
    }
    Ok(CypherPredicate::Field {
        field: parse_cypher_field_ref(left)?,
        op: CypherOp::Eq,
        value: parse_cypher_value(right),
    })
}

fn parse_cypher_field_ref(value: &str) -> Result<CypherFieldRef> {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("id(") && value.ends_with(')') {
        let variable = value[3..value.len() - 1].trim();
        if !is_identifier(variable) {
            bail!("invalid Cypher id() variable: {value}");
        }
        return Ok(CypherFieldRef::Variable {
            variable: variable.to_ascii_lowercase(),
            field: "id".to_owned(),
        });
    }
    if lower.starts_with("nodes(") {
        let open = value
            .find('(')
            .ok_or_else(|| anyhow::anyhow!("invalid Cypher nodes() predicate: {value}"))?;
        let close = find_matching_delimiter(value, open, '(', ')')
            .context("Cypher nodes() predicate has unterminated path variable")?;
        let path_variable = value[open + 1..close].trim();
        if !is_identifier(path_variable) {
            bail!("invalid Cypher nodes() path variable: {value}");
        }
        let rest = value[close + 1..].trim_start();
        if !rest.starts_with('[') {
            bail!("Cypher nodes() predicate requires an index: {value}");
        }
        let bracket_close = find_matching_delimiter(rest, 0, '[', ']')
            .context("Cypher nodes() predicate has unterminated index")?;
        let index = rest[1..bracket_close]
            .trim()
            .parse::<usize>()
            .context("invalid Cypher nodes() index")?;
        let rest = rest[bracket_close + 1..].trim_start();
        let Some(field) = rest.strip_prefix('.') else {
            bail!("Cypher nodes() predicate requires a property: {value}");
        };
        let field = field.trim().trim_matches('`');
        if field.is_empty() {
            bail!("Cypher nodes() predicate requires a property: {value}");
        }
        return Ok(CypherFieldRef::PathNode {
            path_variable: path_variable.to_ascii_lowercase(),
            index,
            field: field.to_ascii_lowercase(),
        });
    }
    let Some((variable, field)) = value.split_once('.') else {
        bail!("Cypher WHERE fields must use variable.property syntax: {value}");
    };
    if !is_identifier(variable.trim()) {
        bail!("invalid Cypher variable in WHERE predicate: {value}");
    }
    Ok(CypherFieldRef::Variable {
        variable: variable.trim().to_ascii_lowercase(),
        field: field.trim().trim_matches('`').to_ascii_lowercase(),
    })
}

fn parse_cypher_value(value: &str) -> CypherValue {
    let value = unquote(value.trim());
    match value.to_ascii_lowercase().as_str() {
        "true" => CypherValue::Bool(true),
        "false" => CypherValue::Bool(false),
        _ => CypherValue::String(value),
    }
}

fn execute_cypher_nodes(
    graph: &Graph,
    pattern: &CypherNodePattern,
    query: &CypherQuery,
) -> Result<QueryResult> {
    let variable = pattern.variable.as_deref().unwrap_or("nodes");
    validate_cypher_vars(&query.predicates, &[variable])?;
    let limit = query.limit.unwrap_or(usize::MAX);
    let ids = graph
        .nodes
        .iter()
        .filter(|node| cypher_node_matches_pattern(graph, node.id, pattern))
        .filter(|node| node_matches_cypher(graph, node.id, variable, &query.predicates))
        .map(|node| node.id)
        .take(limit)
        .collect::<Vec<_>>();
    if returns_edges(&query.returns) || returns_paths(&query.returns) {
        bail!("node MATCH can only RETURN node variables or nodes");
    }
    if returns_properties(&query.returns) {
        return Ok(QueryResult::Rows(
            ids.iter()
                .map(|id| cypher_node_row(graph, *id, variable, &query.returns))
                .collect::<Result<Vec<_>>>()?,
        ));
    }
    if returns_nodes(&query.returns) || returns_variable(&query.returns, variable) {
        return Ok(QueryResult::Nodes(ids));
    }
    if query.returns.is_empty() {
        bail!("Cypher subset requires at least one RETURN item");
    }
    Ok(QueryResult::Nodes(ids))
}

fn execute_cypher_edges(
    graph: &Graph,
    pattern: &CypherEdgePattern,
    query: &CypherQuery,
) -> Result<QueryResult> {
    let start_var = pattern.start.variable.as_deref().unwrap_or("start");
    let end_var = pattern.end.variable.as_deref().unwrap_or("end");
    let edge_var = pattern.edge_variable.as_deref().unwrap_or("edges");
    validate_cypher_vars(&query.predicates, &[start_var, end_var, edge_var])?;
    let limit = query.limit.unwrap_or(usize::MAX);
    let mut edge_ids = Vec::new();
    let mut start_ids = Vec::new();
    let mut end_ids = Vec::new();
    for edge in &graph.edges {
        if !cypher_edge_kind_allowed(pattern, edge.kind, false) {
            continue;
        }
        if !cypher_node_matches_pattern(graph, edge.src, &pattern.start)
            || !cypher_node_matches_pattern(graph, edge.dst, &pattern.end)
            || !edge_binding_matches_cypher(
                graph,
                edge.id,
                start_var,
                edge_var,
                end_var,
                &query.predicates,
            )
        {
            continue;
        }
        edge_ids.push(edge.id);
        start_ids.push(edge.src);
        end_ids.push(edge.dst);
        if edge_ids.len() >= limit {
            break;
        }
    }
    if returns_properties(&query.returns) {
        return Ok(QueryResult::Rows(
            edge_ids
                .iter()
                .zip(start_ids.iter())
                .zip(end_ids.iter())
                .map(|((edge_id, start_id), end_id)| {
                    let binding = CypherEdgeBinding {
                        edge_id: *edge_id,
                        start_id: *start_id,
                        end_id: *end_id,
                        start_var,
                        edge_var,
                        end_var,
                    };
                    cypher_edge_row(graph, &binding, &query.returns)
                })
                .collect::<Result<Vec<_>>>()?,
        ));
    }
    if returns_edges(&query.returns) || returns_variable(&query.returns, edge_var) {
        return Ok(QueryResult::Edges(edge_ids));
    }
    if returns_paths(&query.returns) {
        bail!("edge MATCH can only RETURN node or edge variables");
    }
    let mut nodes = BTreeSet::new();
    for item in &query.returns {
        if return_is_nodes(item) || return_is_variable(item, start_var) {
            nodes.extend(start_ids.iter().copied());
        }
        if return_is_nodes(item) || return_is_variable(item, end_var) {
            nodes.extend(end_ids.iter().copied());
        }
    }
    if nodes.is_empty() {
        bail!("RETURN item is not available from edge MATCH");
    }
    Ok(QueryResult::Nodes(nodes.into_iter().collect()))
}

fn execute_cypher_paths(
    graph: &Graph,
    pattern: &CypherEdgePattern,
    query: &CypherQuery,
) -> Result<QueryResult> {
    let start_var = pattern.start.variable.as_deref().unwrap_or("start");
    let end_var = pattern.end.variable.as_deref().unwrap_or("end");
    let edge_var = pattern.edge_variable.as_deref().unwrap_or("edges");
    let path_var = pattern.path_variable.as_deref().unwrap_or("path");
    validate_cypher_vars(&query.predicates, &[start_var, end_var, edge_var, path_var])?;
    let starts = cypher_candidate_nodes(graph, &pattern.start, start_var, &query.predicates);
    let targets = cypher_candidate_nodes(graph, &pattern.end, end_var, &query.predicates);
    let limit = query.limit.unwrap_or(10);
    let paths = if pattern.shortest {
        cypher_shortest_paths(graph, &starts, &targets, pattern, &query.predicates, limit)
    } else {
        cypher_bounded_paths(graph, &starts, &targets, pattern, &query.predicates, limit)
    };
    if returns_paths(&query.returns)
        || pattern
            .path_variable
            .as_deref()
            .is_some_and(|var| returns_variable(&query.returns, var))
    {
        return Ok(QueryResult::Paths(paths));
    }
    if returns_edges(&query.returns) {
        let mut edge_ids = BTreeSet::new();
        for path in &paths {
            edge_ids.extend(path.edges.iter().copied());
        }
        return Ok(QueryResult::Edges(edge_ids.into_iter().collect()));
    }
    if returns_nodes(&query.returns)
        || query
            .returns
            .iter()
            .any(|item| return_is_variable(item, start_var) || return_is_variable(item, end_var))
    {
        let mut node_ids = BTreeSet::new();
        for path in &paths {
            if returns_nodes(&query.returns) || returns_variable(&query.returns, start_var) {
                if let Some(node) = path.nodes.first() {
                    node_ids.insert(*node);
                }
            }
            if returns_nodes(&query.returns) || returns_variable(&query.returns, end_var) {
                if let Some(node) = path.nodes.last() {
                    node_ids.insert(*node);
                }
            }
        }
        return Ok(QueryResult::Nodes(node_ids.into_iter().collect()));
    }
    bail!("RETURN item is not available from path MATCH")
}

fn cypher_candidate_nodes(
    graph: &Graph,
    pattern: &CypherNodePattern,
    _variable: &str,
    _predicates: &[CypherPredicate],
) -> Vec<NodeId> {
    graph
        .nodes
        .iter()
        .filter(|node| cypher_node_matches_pattern(graph, node.id, pattern))
        .map(|node| node.id)
        .collect()
}

fn cypher_shortest_paths(
    graph: &Graph,
    starts: &[NodeId],
    targets: &[NodeId],
    pattern: &CypherEdgePattern,
    predicates: &[CypherPredicate],
    limit: usize,
) -> Vec<PathResult> {
    if starts.is_empty() || targets.is_empty() || limit == 0 {
        return Vec::new();
    }
    let target_set = targets.iter().copied().collect::<HashSet<_>>();
    let mut results = Vec::new();
    for &start in starts {
        let mut queue = VecDeque::from([PathState {
            nodes: vec![start],
            edges: Vec::new(),
        }]);
        let mut best_depth = None;
        while let Some(state) = queue.pop_front() {
            let depth = state.edges.len();
            if best_depth.is_some_and(|best| depth > best) {
                break;
            }
            let current = *state.nodes.last().unwrap_or(&0);
            if depth >= pattern.min_depth
                && target_set.contains(&current)
                && path_matches_cypher(graph, pattern, &state, predicates)
            {
                best_depth = Some(depth);
                results.push(path_state_to_result(graph, state));
                if results.len() >= limit {
                    return results;
                }
                continue;
            }
            if depth >= pattern.max_depth {
                continue;
            }
            push_cypher_path_extensions(graph, pattern, &state, &mut queue, true);
        }
    }
    results
}

fn cypher_bounded_paths(
    graph: &Graph,
    starts: &[NodeId],
    targets: &[NodeId],
    pattern: &CypherEdgePattern,
    predicates: &[CypherPredicate],
    limit: usize,
) -> Vec<PathResult> {
    if starts.is_empty() || targets.is_empty() || limit == 0 {
        return Vec::new();
    }
    let target_set = targets.iter().copied().collect::<HashSet<_>>();
    let mut queue = VecDeque::new();
    let mut results = Vec::new();
    for &start in starts {
        queue.push_back(PathState {
            nodes: vec![start],
            edges: Vec::new(),
        });
    }
    while let Some(state) = queue.pop_front() {
        let depth = state.edges.len();
        let current = *state.nodes.last().unwrap_or(&0);
        if depth >= pattern.min_depth
            && target_set.contains(&current)
            && path_matches_cypher(graph, pattern, &state, predicates)
        {
            results.push(path_state_to_result(graph, state.clone()));
            if results.len() >= limit {
                break;
            }
        }
        if depth >= pattern.max_depth {
            continue;
        }
        push_cypher_path_extensions(graph, pattern, &state, &mut queue, false);
    }
    results
}

fn push_cypher_path_extensions(
    graph: &Graph,
    pattern: &CypherEdgePattern,
    state: &PathState,
    queue: &mut VecDeque<PathState>,
    default_attack_edges: bool,
) {
    let Some(current) = state.nodes.last().copied() else {
        return;
    };
    for edge in graph.outgoing_edges(current) {
        if !cypher_edge_kind_allowed(pattern, edge.kind, default_attack_edges) {
            continue;
        }
        if state.nodes.contains(&edge.dst) {
            continue;
        }
        let mut next = state.clone();
        next.nodes.push(edge.dst);
        next.edges.push(edge.id);
        queue.push_back(next);
    }
}

fn path_state_to_result(graph: &Graph, state: PathState) -> PathResult {
    let steps = state
        .edges
        .iter()
        .filter_map(|edge_id| {
            let edge = graph.edge(*edge_id)?;
            Some(abh_algorithms::PathStep {
                edge_id: *edge_id,
                src: edge.src,
                dst: edge.dst,
                kind: edge.kind,
            })
        })
        .collect::<Vec<_>>();
    PathResult {
        length: state.edges.len(),
        nodes: state.nodes,
        edges: state.edges,
        steps,
        risk: "Cypher path match".to_owned(),
    }
}

fn cypher_node_matches_pattern(
    graph: &Graph,
    node_id: NodeId,
    pattern: &CypherNodePattern,
) -> bool {
    let Some(node) = graph.node(node_id) else {
        return false;
    };
    if pattern.kind.is_some_and(|kind| node.kind != kind) {
        return false;
    }
    pattern
        .properties
        .iter()
        .all(|(field, value)| cypher_node_value_matches(graph, node_id, field, value))
}

fn cypher_edge_kind_allowed(
    pattern: &CypherEdgePattern,
    kind: EdgeKind,
    default_attack_edges: bool,
) -> bool {
    if let Some(kinds) = &pattern.edge_kinds {
        return kinds.contains(&kind);
    }
    !default_attack_edges || is_attack_edge(kind)
}

fn path_matches_cypher(
    graph: &Graph,
    pattern: &CypherEdgePattern,
    state: &PathState,
    predicates: &[CypherPredicate],
) -> bool {
    let start_var = pattern.start.variable.as_deref().unwrap_or("start");
    let end_var = pattern.end.variable.as_deref().unwrap_or("end");
    let edge_var = pattern.edge_variable.as_deref().unwrap_or("edges");
    let path_var = pattern.path_variable.as_deref().unwrap_or("path");
    let context = CypherPathPredicateContext {
        graph,
        state,
        start_var,
        end_var,
        edge_var,
        path_var,
    };
    for predicate in predicates {
        if !cypher_path_predicate_matches(&context, predicate) {
            return false;
        }
    }
    true
}

struct CypherPathPredicateContext<'a> {
    graph: &'a Graph,
    state: &'a PathState,
    start_var: &'a str,
    end_var: &'a str,
    edge_var: &'a str,
    path_var: &'a str,
}

fn cypher_path_predicate_matches(
    context: &CypherPathPredicateContext<'_>,
    predicate: &CypherPredicate,
) -> bool {
    let CypherPathPredicateContext {
        graph,
        state,
        start_var,
        end_var,
        edge_var,
        path_var,
    } = context;
    match predicate {
        CypherPredicate::All(predicates) => predicates
            .iter()
            .all(|predicate| cypher_path_predicate_matches(context, predicate)),
        CypherPredicate::Any(predicates) => predicates
            .iter()
            .any(|predicate| cypher_path_predicate_matches(context, predicate)),
        CypherPredicate::Not(predicate) => !cypher_path_predicate_matches(context, predicate),
        CypherPredicate::Label { variable, kind } => {
            let node_id = cypher_path_variable_node(state, start_var, end_var, variable);
            node_id
                .and_then(|node_id| graph.node(node_id))
                .is_some_and(|node| node.kind == *kind)
        }
        CypherPredicate::Field { field, op, value } => match field {
            CypherFieldRef::Variable { variable, field } => {
                if variable.eq_ignore_ascii_case(start_var) {
                    let Some(node_id) = state.nodes.first().copied() else {
                        return false;
                    };
                    node_field_predicate_matches(graph, node_id, field, *op, value)
                } else if variable.eq_ignore_ascii_case(end_var) {
                    let Some(node_id) = state.nodes.last().copied() else {
                        return false;
                    };
                    node_field_predicate_matches(graph, node_id, field, *op, value)
                } else if variable.eq_ignore_ascii_case(edge_var) {
                    state.edges.iter().all(|edge_id| {
                        edge_field_predicate_matches(graph, *edge_id, field, *op, value)
                    })
                } else {
                    !variable.eq_ignore_ascii_case(path_var)
                }
            }
            CypherFieldRef::PathNode {
                path_variable,
                index,
                field,
            } => {
                if path_variable.eq_ignore_ascii_case(path_var) {
                    let Some(node_id) = state.nodes.get(*index).copied() else {
                        return false;
                    };
                    node_field_predicate_matches(graph, node_id, field, *op, value)
                } else {
                    true
                }
            }
        },
        CypherPredicate::VariableCompare {
            left,
            right,
            equals,
        } => {
            let left = cypher_path_variable_node(state, start_var, end_var, left);
            let right = cypher_path_variable_node(state, start_var, end_var, right);
            let matches = left.is_some() && right.is_some() && left == right;
            matches == *equals
        }
    }
}

fn cypher_path_variable_node(
    state: &PathState,
    start_var: &str,
    end_var: &str,
    variable: &str,
) -> Option<NodeId> {
    if variable.eq_ignore_ascii_case(start_var) {
        state.nodes.first().copied()
    } else if variable.eq_ignore_ascii_case(end_var) {
        state.nodes.last().copied()
    } else {
        None
    }
}

fn node_matches_cypher(
    graph: &Graph,
    node_id: NodeId,
    variable: &str,
    predicates: &[CypherPredicate],
) -> bool {
    predicates
        .iter()
        .all(|predicate| node_cypher_predicate_matches(graph, node_id, variable, predicate))
}

fn edge_binding_matches_cypher(
    graph: &Graph,
    edge_id: EdgeId,
    start_var: &str,
    edge_var: &str,
    end_var: &str,
    predicates: &[CypherPredicate],
) -> bool {
    let Some(edge) = graph.edge(edge_id) else {
        return false;
    };
    predicates.iter().all(|predicate| {
        edge_binding_predicate_matches(
            graph, edge.src, edge_id, edge.dst, start_var, edge_var, end_var, predicate,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn edge_binding_predicate_matches(
    graph: &Graph,
    start_id: NodeId,
    edge_id: EdgeId,
    end_id: NodeId,
    start_var: &str,
    edge_var: &str,
    end_var: &str,
    predicate: &CypherPredicate,
) -> bool {
    match predicate {
        CypherPredicate::All(predicates) => predicates.iter().all(|predicate| {
            edge_binding_predicate_matches(
                graph, start_id, edge_id, end_id, start_var, edge_var, end_var, predicate,
            )
        }),
        CypherPredicate::Any(predicates) => predicates.iter().any(|predicate| {
            edge_binding_predicate_matches(
                graph, start_id, edge_id, end_id, start_var, edge_var, end_var, predicate,
            )
        }),
        CypherPredicate::Not(predicate) => !edge_binding_predicate_matches(
            graph, start_id, edge_id, end_id, start_var, edge_var, end_var, predicate,
        ),
        CypherPredicate::Label { variable, kind } => {
            let node_id = if variable.eq_ignore_ascii_case(start_var) {
                Some(start_id)
            } else if variable.eq_ignore_ascii_case(end_var) {
                Some(end_id)
            } else {
                None
            };
            node_id
                .and_then(|id| graph.node(id))
                .is_some_and(|node| node.kind == *kind)
        }
        CypherPredicate::Field { field, op, value } => match field {
            CypherFieldRef::Variable { variable, field }
                if variable.eq_ignore_ascii_case(start_var) =>
            {
                node_field_predicate_matches(graph, start_id, field, *op, value)
            }
            CypherFieldRef::Variable { variable, field }
                if variable.eq_ignore_ascii_case(end_var) =>
            {
                node_field_predicate_matches(graph, end_id, field, *op, value)
            }
            CypherFieldRef::Variable { variable, field }
                if variable.eq_ignore_ascii_case(edge_var) =>
            {
                edge_field_predicate_matches(graph, edge_id, field, *op, value)
            }
            _ => false,
        },
        CypherPredicate::VariableCompare {
            left,
            right,
            equals,
        } => {
            let resolve = |variable: &str| {
                if variable.eq_ignore_ascii_case(start_var) {
                    Some(start_id)
                } else if variable.eq_ignore_ascii_case(end_var) {
                    Some(end_id)
                } else {
                    None
                }
            };
            let left = resolve(left);
            let right = resolve(right);
            (left.is_some() && left == right) == *equals
        }
    }
}

fn node_cypher_predicate_matches(
    graph: &Graph,
    node_id: NodeId,
    variable: &str,
    predicate: &CypherPredicate,
) -> bool {
    match predicate {
        CypherPredicate::All(predicates) => predicates
            .iter()
            .all(|predicate| node_cypher_predicate_matches(graph, node_id, variable, predicate)),
        CypherPredicate::Any(predicates) => {
            let relevant = predicates
                .iter()
                .filter(|predicate| cypher_predicate_mentions_variable(predicate, variable))
                .collect::<Vec<_>>();
            relevant.is_empty()
                || relevant.iter().any(|predicate| {
                    node_cypher_predicate_matches(graph, node_id, variable, predicate)
                })
        }
        CypherPredicate::Not(predicate) => {
            !node_cypher_predicate_matches(graph, node_id, variable, predicate)
        }
        CypherPredicate::Label {
            variable: predicate_variable,
            kind,
        } if predicate_variable.eq_ignore_ascii_case(variable) => {
            graph.node(node_id).is_some_and(|node| node.kind == *kind)
        }
        CypherPredicate::Field {
            field:
                CypherFieldRef::Variable {
                    variable: predicate_variable,
                    field,
                },
            op,
            value,
        } if predicate_variable.eq_ignore_ascii_case(variable) => {
            node_field_predicate_matches(graph, node_id, field, *op, value)
        }
        _ => true,
    }
}

fn cypher_node_value_matches(
    graph: &Graph,
    node_id: NodeId,
    field: &str,
    expected: &CypherValue,
) -> bool {
    let Some(actual) = resolve_cypher_node_field(graph, node_id, field) else {
        return false;
    };
    cypher_resolved_value_matches(&actual, CypherOp::Eq, expected)
}

fn node_field_predicate_matches(
    graph: &Graph,
    node_id: NodeId,
    field: &str,
    op: CypherOp,
    expected: &CypherValue,
) -> bool {
    match op {
        CypherOp::IsNull => return resolve_cypher_node_field(graph, node_id, field).is_none(),
        CypherOp::IsNotNull => return resolve_cypher_node_field(graph, node_id, field).is_some(),
        _ => {}
    }
    let Some(actual) = resolve_cypher_node_field(graph, node_id, field) else {
        return false;
    };
    cypher_resolved_value_matches(&actual, op, expected)
}

fn edge_field_predicate_matches(
    graph: &Graph,
    edge_id: EdgeId,
    field: &str,
    op: CypherOp,
    expected: &CypherValue,
) -> bool {
    match op {
        CypherOp::IsNull => return resolve_cypher_edge_field(graph, edge_id, field).is_none(),
        CypherOp::IsNotNull => return resolve_cypher_edge_field(graph, edge_id, field).is_some(),
        _ => {}
    }
    let Some(actual) = resolve_cypher_edge_field(graph, edge_id, field) else {
        return false;
    };
    cypher_resolved_value_matches(&actual, op, expected)
}

fn numeric_cypher_predicate_matches(
    actual: NumericValue,
    op: CypherOp,
    expected: NumericValue,
) -> bool {
    if matches!(op, CypherOp::Eq | CypherOp::NotEq) {
        let equals = numeric_value_cmp(actual, expected) == Some(Ordering::Equal);
        return if op == CypherOp::Eq { equals } else { !equals };
    }
    let op = match op {
        CypherOp::GreaterThan => PredicateOp::GreaterThan,
        CypherOp::LessThan => PredicateOp::LessThan,
        CypherOp::GreaterThanOrEqual => PredicateOp::GreaterThanOrEqual,
        CypherOp::LessThanOrEqual => PredicateOp::LessThanOrEqual,
        _ => return false,
    };
    numeric_predicate_matches(actual, op, expected)
}

fn cypher_resolved_value_matches(
    actual: &CypherResolvedValue,
    op: CypherOp,
    expected: &CypherValue,
) -> bool {
    match expected {
        CypherValue::Bool(expected) => match actual {
            CypherResolvedValue::Bool(actual) => cypher_bool_compare(*actual, op, *expected),
            _ => false,
        },
        CypherValue::Number(expected) => resolved_numeric_value(actual)
            .is_some_and(|actual| numeric_cypher_predicate_matches(actual, op, *expected)),
        CypherValue::String(expected) => {
            let actual = resolved_value_as_string(actual);
            cypher_string_compare(&actual, op, &CypherValue::String(expected.clone()))
        }
    }
}

fn resolved_numeric_value(value: &CypherResolvedValue) -> Option<NumericValue> {
    match value {
        CypherResolvedValue::Number(value) => Some(*value),
        CypherResolvedValue::String(value) => parse_numeric_value(value).ok(),
        CypherResolvedValue::Bool(_) => None,
    }
}

fn resolved_value_as_string(value: &CypherResolvedValue) -> String {
    match value {
        CypherResolvedValue::String(value) => value.clone(),
        CypherResolvedValue::Bool(value) => value.to_string(),
        CypherResolvedValue::Number(NumericValue::Signed(value)) => value.to_string(),
        CypherResolvedValue::Number(NumericValue::Unsigned(value)) => value.to_string(),
        CypherResolvedValue::Number(NumericValue::Float(value)) => value.to_string(),
    }
}

fn resolve_cypher_node_field(
    graph: &Graph,
    node_id: NodeId,
    field: &str,
) -> Option<CypherResolvedValue> {
    let node = graph.node(node_id)?;
    let normalized = normalize_field_key(field);
    match normalized.as_str() {
        "id" => {
            return Some(CypherResolvedValue::Number(NumericValue::Unsigned(
                node_id.into(),
            )))
        }
        "name" => {
            return Some(CypherResolvedValue::String(
                graph.str(node.primary_name).to_owned(),
            ))
        }
        "kind" | "label" => {
            return Some(CypherResolvedValue::String(node.kind.as_str().to_owned()))
        }
        "objectid" | "objectidentifier" => {
            return node
                .object_id
                .map(|id| CypherResolvedValue::String(graph.str(id).to_owned()))
        }
        "sid" | "objectsid" => {
            return node
                .sid
                .map(|id| CypherResolvedValue::String(graph.str(id).to_owned()))
        }
        "distinguishedname" | "dn" => {
            return node
                .distinguished_name
                .map(|id| CypherResolvedValue::String(graph.str(id).to_owned()))
        }
        _ => {}
    }
    if is_builtin_node_bool_field(&normalized) {
        return cypher_node_bool(graph, node_id, &normalized).map(CypherResolvedValue::Bool);
    }
    property_to_cypher_value(graph, graph.node_property_ci(node_id, field)?)
}

fn resolve_cypher_edge_field(
    graph: &Graph,
    edge_id: EdgeId,
    field: &str,
) -> Option<CypherResolvedValue> {
    let edge = graph.edge(edge_id)?;
    match normalize_field_key(field).as_str() {
        "id" => Some(CypherResolvedValue::Number(NumericValue::Unsigned(
            edge_id.into(),
        ))),
        "kind" | "type" | "label" => {
            Some(CypherResolvedValue::String(edge.kind.as_str().to_owned()))
        }
        "source" | "src" | "from" => Some(CypherResolvedValue::Number(NumericValue::Unsigned(
            edge.src.into(),
        ))),
        "target" | "dst" | "to" => Some(CypherResolvedValue::Number(NumericValue::Unsigned(
            edge.dst.into(),
        ))),
        "inherited" => Some(CypherResolvedValue::Bool(
            edge.flags.contains(abh_schema::EdgeFlags::INHERITED),
        )),
        "unresolved" => Some(CypherResolvedValue::Bool(
            edge.flags.contains(abh_schema::EdgeFlags::UNRESOLVED),
        )),
        _ => property_to_cypher_value(graph, graph.edge_property_ci(edge_id, field)?),
    }
}

fn property_to_cypher_value(graph: &Graph, value: &PropertyValue) -> Option<CypherResolvedValue> {
    Some(match value {
        PropertyValue::String(id) => CypherResolvedValue::String(graph.str(*id).to_owned()),
        PropertyValue::Bool(value) => CypherResolvedValue::Bool(*value),
        PropertyValue::I64(value) => {
            CypherResolvedValue::Number(NumericValue::Signed(i128::from(*value)))
        }
        PropertyValue::U64(value) => {
            CypherResolvedValue::Number(NumericValue::Unsigned(u128::from(*value)))
        }
        PropertyValue::F64(value) if value.is_finite() => {
            CypherResolvedValue::Number(NumericValue::Float(*value))
        }
        PropertyValue::F64(_) => return None,
    })
}

fn normalize_field_key(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn is_builtin_node_bool_field(field: &str) -> bool {
    matches!(
        field,
        "enabled"
            | "owned"
            | "highvalue"
            | "tier0"
            | "tierzero"
            | "hasspn"
            | "kerberoastable"
            | "dontreqpreauth"
            | "asreproastable"
            | "haslaps"
            | "laps"
            | "isdc"
            | "domaincontroller"
            | "isaclprotected"
            | "aclinheritancedenied"
            | "deleted"
            | "isdeleted"
    )
}

fn cypher_node_field(graph: &Graph, node_id: NodeId, field: &str) -> Option<String> {
    resolve_cypher_node_field(graph, node_id, field).map(|value| resolved_value_as_string(&value))
}

fn cypher_edge_field(graph: &Graph, edge_id: EdgeId, field: &str) -> Option<String> {
    resolve_cypher_edge_field(graph, edge_id, field).map(|value| resolved_value_as_string(&value))
}

fn cypher_bool_compare(actual: bool, op: CypherOp, expected: bool) -> bool {
    match op {
        CypherOp::Eq => actual == expected,
        CypherOp::NotEq => actual != expected,
        _ => false,
    }
}

fn cypher_string_compare(actual: &str, op: CypherOp, expected: &CypherValue) -> bool {
    let CypherValue::String(expected) = expected else {
        return false;
    };
    let actual_lower = actual.to_ascii_lowercase();
    let expected_lower = expected.to_ascii_lowercase();
    match op {
        CypherOp::Eq => actual == expected,
        CypherOp::NotEq => actual != expected,
        CypherOp::Contains => actual_lower.contains(&expected_lower),
        CypherOp::StartsWith => actual_lower.starts_with(&expected_lower),
        CypherOp::EndsWith => actual_lower.ends_with(&expected_lower),
        CypherOp::Regex => Regex::new(expected)
            .map(|regex| regex.is_match(actual))
            .unwrap_or(false),
        CypherOp::GreaterThan
        | CypherOp::LessThan
        | CypherOp::GreaterThanOrEqual
        | CypherOp::LessThanOrEqual
        | CypherOp::IsNull
        | CypherOp::IsNotNull => false,
    }
}

fn validate_cypher_vars(predicates: &[CypherPredicate], variables: &[&str]) -> Result<()> {
    for predicate in predicates {
        for predicate_variable in cypher_predicate_variables(predicate) {
            if !variables
                .iter()
                .any(|variable| predicate_variable.eq_ignore_ascii_case(variable))
            {
                bail!(
                    "Cypher WHERE references unknown variable: {}",
                    predicate_variable
                );
            }
        }
    }
    Ok(())
}

fn cypher_predicate_variables(predicate: &CypherPredicate) -> Vec<&str> {
    match predicate {
        CypherPredicate::All(predicates) | CypherPredicate::Any(predicates) => predicates
            .iter()
            .flat_map(cypher_predicate_variables)
            .collect(),
        CypherPredicate::Not(predicate) => cypher_predicate_variables(predicate),
        CypherPredicate::Label { variable, .. } => vec![variable.as_str()],
        CypherPredicate::Field { field, .. } => match field {
            CypherFieldRef::Variable { variable, .. } => vec![variable.as_str()],
            CypherFieldRef::PathNode { path_variable, .. } => vec![path_variable.as_str()],
        },
        CypherPredicate::VariableCompare { left, right, .. } => vec![left.as_str(), right.as_str()],
    }
}

fn cypher_predicate_mentions_variable(predicate: &CypherPredicate, variable: &str) -> bool {
    cypher_predicate_variables(predicate)
        .into_iter()
        .any(|found| found.eq_ignore_ascii_case(variable))
}

fn returns_nodes(items: &[CypherReturnItem]) -> bool {
    items.iter().any(return_is_nodes)
}

fn return_is_nodes(item: &CypherReturnItem) -> bool {
    matches!(item, CypherReturnItem::Nodes)
}

fn returns_edges(items: &[CypherReturnItem]) -> bool {
    items
        .iter()
        .any(|item| matches!(item, CypherReturnItem::Edges))
}

fn returns_paths(items: &[CypherReturnItem]) -> bool {
    items
        .iter()
        .any(|item| matches!(item, CypherReturnItem::Paths))
}

fn returns_properties(items: &[CypherReturnItem]) -> bool {
    items
        .iter()
        .any(|item| matches!(item, CypherReturnItem::Property { .. }))
}

fn returns_variable(items: &[CypherReturnItem], variable: &str) -> bool {
    items.iter().any(|item| return_is_variable(item, variable))
}

fn return_is_variable(item: &CypherReturnItem, variable: &str) -> bool {
    matches!(item, CypherReturnItem::Variable(item_variable) if item_variable.eq_ignore_ascii_case(variable))
}

fn cypher_node_row(
    graph: &Graph,
    node_id: NodeId,
    variable: &str,
    returns: &[CypherReturnItem],
) -> Result<QueryRow> {
    returns
        .iter()
        .map(|item| match item {
            CypherReturnItem::Property {
                variable: item_variable,
                field,
            } if item_variable.eq_ignore_ascii_case(variable) => Ok((
                cypher_return_label(item),
                cypher_node_field(graph, node_id, field).unwrap_or_default(),
            )),
            CypherReturnItem::Variable(item_variable)
                if item_variable.eq_ignore_ascii_case(variable) =>
            {
                Ok((cypher_return_label(item), cypher_node_ref(graph, node_id)))
            }
            CypherReturnItem::Nodes => Ok(("nodes".to_owned(), cypher_node_ref(graph, node_id))),
            _ => bail!("RETURN item is not available from node MATCH"),
        })
        .collect()
}

struct CypherEdgeBinding<'a> {
    edge_id: EdgeId,
    start_id: NodeId,
    end_id: NodeId,
    start_var: &'a str,
    edge_var: &'a str,
    end_var: &'a str,
}

fn cypher_edge_row(
    graph: &Graph,
    binding: &CypherEdgeBinding<'_>,
    returns: &[CypherReturnItem],
) -> Result<QueryRow> {
    let CypherEdgeBinding {
        edge_id,
        start_id,
        end_id,
        start_var,
        edge_var,
        end_var,
    } = binding;
    returns
        .iter()
        .map(|item| match item {
            CypherReturnItem::Property { variable, field }
                if variable.eq_ignore_ascii_case(start_var) =>
            {
                Ok((
                    cypher_return_label(item),
                    cypher_node_field(graph, *start_id, field).unwrap_or_default(),
                ))
            }
            CypherReturnItem::Property { variable, field }
                if variable.eq_ignore_ascii_case(end_var) =>
            {
                Ok((
                    cypher_return_label(item),
                    cypher_node_field(graph, *end_id, field).unwrap_or_default(),
                ))
            }
            CypherReturnItem::Property { variable, field }
                if variable.eq_ignore_ascii_case(edge_var) =>
            {
                Ok((
                    cypher_return_label(item),
                    cypher_edge_field(graph, *edge_id, field).unwrap_or_default(),
                ))
            }
            CypherReturnItem::Variable(variable) if variable.eq_ignore_ascii_case(start_var) => {
                Ok((cypher_return_label(item), cypher_node_ref(graph, *start_id)))
            }
            CypherReturnItem::Variable(variable) if variable.eq_ignore_ascii_case(end_var) => {
                Ok((cypher_return_label(item), cypher_node_ref(graph, *end_id)))
            }
            CypherReturnItem::Variable(variable) if variable.eq_ignore_ascii_case(edge_var) => {
                Ok((
                    cypher_return_label(item),
                    cypher_edge_field(graph, *edge_id, "kind").unwrap_or_default(),
                ))
            }
            CypherReturnItem::Nodes => Ok((
                "nodes".to_owned(),
                format!(
                    "{} -> {}",
                    cypher_node_ref(graph, *start_id),
                    cypher_node_ref(graph, *end_id)
                ),
            )),
            CypherReturnItem::Edges => Ok((
                "edges".to_owned(),
                cypher_edge_field(graph, *edge_id, "kind").unwrap_or_default(),
            )),
            _ => bail!("RETURN item is not available from edge MATCH"),
        })
        .collect()
}

fn cypher_return_label(item: &CypherReturnItem) -> String {
    match item {
        CypherReturnItem::Variable(variable) => variable.clone(),
        CypherReturnItem::Property { variable, field } => format!("{variable}.{field}"),
        CypherReturnItem::Nodes => "nodes".to_owned(),
        CypherReturnItem::Edges => "edges".to_owned(),
        CypherReturnItem::Paths => "paths".to_owned(),
    }
}

fn cypher_node_ref(graph: &Graph, node_id: NodeId) -> String {
    graph
        .node(node_id)
        .map(|node| format!("[{}] {}", node.kind, graph.node_name(node_id)))
        .unwrap_or_else(|| graph.node_name(node_id).to_owned())
}

fn optional_identifier(value: &str) -> Result<Option<String>> {
    if value.is_empty() {
        Ok(None)
    } else if is_identifier(value) {
        Ok(Some(value.to_ascii_lowercase()))
    } else {
        bail!("invalid Cypher identifier: {value}");
    }
}

fn is_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn starts_with_keyword(value: &str, keyword: &str) -> bool {
    value.len() >= keyword.len()
        && value[..keyword.len()].eq_ignore_ascii_case(keyword)
        && value[keyword.len()..]
            .chars()
            .next()
            .is_none_or(|ch| !is_keyword_char(ch))
}

fn strip_cypher_wrapping_parens(mut value: &str) -> &str {
    loop {
        let trimmed = value.trim();
        if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
            return trimmed;
        }
        let Some(close) = find_matching_delimiter(trimmed, 0, '(', ')') else {
            return trimmed;
        };
        if close != trimmed.len() - 1 {
            return trimmed;
        }
        let inner = trimmed[1..trimmed.len() - 1].trim();
        if !inner.contains("-[") {
            return trimmed;
        }
        value = inner;
    }
}

fn strip_cypher_predicate_parens(mut value: &str) -> &str {
    loop {
        let trimmed = value.trim();
        if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
            return trimmed;
        }
        let Some(close) = find_matching_delimiter(trimmed, 0, '(', ')') else {
            return trimmed;
        };
        if close != trimmed.len() - 1 {
            return trimmed;
        }
        value = trimmed[1..trimmed.len() - 1].trim();
    }
}

fn keyword_end(value: &str, idx: usize, keyword: &str) -> Result<usize> {
    let end = idx + keyword.len();
    if value
        .get(idx..end)
        .is_some_and(|found| found.eq_ignore_ascii_case(keyword))
    {
        Ok(end)
    } else {
        bail!("expected Cypher keyword {keyword}")
    }
}

fn find_keyword_outside_quotes(value: &str, keyword: &str, start: usize) -> Option<usize> {
    let keyword_lower = keyword.to_ascii_lowercase();
    let lower = value.to_ascii_lowercase();
    let mut offset = start.min(value.len());
    while let Some(relative) = lower[offset..].find(&keyword_lower) {
        let idx = offset + relative;
        let end = idx + keyword.len();
        if is_outside_quotes(value, idx)
            && value[..idx]
                .chars()
                .next_back()
                .is_none_or(|ch| !is_keyword_char(ch))
            && value[end..]
                .chars()
                .next()
                .is_none_or(|ch| !is_keyword_char(ch))
        {
            return Some(idx);
        }
        offset = end;
    }
    None
}

fn find_operator_outside_quotes(value: &str, operator: &str) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(relative) = value[offset..].find(operator) {
        let idx = offset + relative;
        if is_outside_quotes(value, idx) {
            return Some(idx);
        }
        offset = idx + operator.len();
    }
    None
}

fn split_keyword_top_level(value: &str, keyword: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quote = None;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut escaped = false;
    let lower = value.to_ascii_lowercase();
    let keyword_lower = keyword.to_ascii_lowercase();
    for (idx, ch) in value.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            _ => {}
        }
        if paren_depth == 0
            && bracket_depth == 0
            && brace_depth == 0
            && lower[idx..].starts_with(&keyword_lower)
        {
            let end = idx + keyword.len();
            if value[..idx]
                .chars()
                .next_back()
                .is_none_or(|ch| !is_keyword_char(ch))
                && value[end..]
                    .chars()
                    .next()
                    .is_none_or(|ch| !is_keyword_char(ch))
            {
                parts.push(value[start..idx].trim().to_owned());
                start = end;
            }
        }
    }
    parts.push(value[start..].trim().to_owned());
    parts.into_iter().filter(|part| !part.is_empty()).collect()
}

fn find_top_level_char(value: &str, needle: char) -> Option<usize> {
    let mut quote = None;
    let mut escaped = false;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    for (idx, ch) in value.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            c if c == needle && paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                return Some(idx);
            }
            _ => {}
        }
    }
    None
}

fn find_matching_delimiter(value: &str, open_idx: usize, open: char, close: char) -> Option<usize> {
    let mut quote = None;
    let mut escaped = false;
    let mut depth = 0usize;
    for (idx, ch) in value.char_indices().skip_while(|(idx, _)| *idx < open_idx) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            c if c == open => depth += 1,
            c if c == close => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_outside_quotes(value: &str, target_idx: usize) -> bool {
    let mut quote = None;
    let mut escaped = false;
    for (idx, ch) in value.char_indices() {
        if idx >= target_idx {
            break;
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        }
    }
    quote.is_none()
}

fn is_keyword_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

#[cfg(test)]
mod tests {
    use super::*;
    use abh_graph::{GraphBuilder, NodeDraft};
    use abh_schema::EdgeFlags;
    use std::collections::BTreeMap;

    fn sample_graph() -> Graph {
        let mut builder = GraphBuilder::new();
        let description_key = builder.intern("description").unwrap();
        let description_value = builder.intern("Tier 1 operator").unwrap();
        let mut alice = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        alice.flags.set(NodeFlags::ENABLED, true);
        alice
            .props
            .insert(description_key, PropertyValue::String(description_value));
        let alice = builder.add_or_get_node(alice).unwrap();
        let mut bob = NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL");
        bob.flags.set(NodeFlags::ENABLED, false);
        let bob = builder.add_or_get_node(bob).unwrap();
        let itsecurity = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ITSECURITY@CORP.LOCAL"))
            .unwrap();
        let mut admins = NodeDraft::new(NodeKind::Group, "DOMAIN ADMINS@CORP.LOCAL");
        admins.object_id = Some("S-1-5-21-1-512".to_owned());
        admins.sid = Some("S-1-5-21-1-512".to_owned());
        let admins = builder.add_or_get_node(admins).unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        builder
            .add_edge(
                alice,
                itsecurity,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                itsecurity,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                bob,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                admins,
                computer,
                EdgeKind::Owns,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                alice,
                computer,
                EdgeKind::WriteSPN,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder.finish().unwrap()
    }

    #[test]
    fn parses_nodes_query() {
        let (function, args) =
            parse_function("nodes(kind=User, enabled=true, hasspn=true)").unwrap();
        assert_eq!(function, "nodes");
        let predicates = parse_predicates(&args).unwrap();
        assert_eq!(predicates.len(), 3);
    }

    #[test]
    fn native_contains_matches_scalar_attributes_case_insensitively() {
        let mut builder = GraphBuilder::new();
        let key = builder.intern("sAMAccountName").unwrap();
        let value = builder.intern("PEDRO").unwrap();
        let mut pedro = NodeDraft::new(NodeKind::User, "PEDRO@CORP.LOCAL");
        pedro.props.insert(key, PropertyValue::String(value));
        builder.add_or_get_node(pedro).unwrap();
        builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let graph = builder.finish().unwrap();

        let result = execute_query(&graph, "nodes(kind=User, samaccountname~=\"edr\")").unwrap();
        let QueryResult::Nodes(nodes) = result else {
            panic!("expected node result");
        };
        assert_eq!(nodes.len(), 1);
        assert_eq!(graph.node_name(nodes[0]), "PEDRO@CORP.LOCAL");
    }

    #[test]
    fn native_contains_supports_identity_fields_and_rejects_other_functions() {
        let graph = sample_graph();
        let result = execute_query(&graph, "nodes(name~=\"alice\")").unwrap();
        let QueryResult::Nodes(nodes) = result else {
            panic!("expected node result");
        };
        assert_eq!(nodes.len(), 1);
        assert!(execute_query(&graph, "edges(kind~=\"generic\")").is_err());
        assert!(execute_query(&graph, "path(from=alice, to=bob, name~=\"x\")").is_err());
        assert!(execute_query(&graph, "nodes(limit~=\"1\")").is_err());
    }

    #[test]
    fn native_exact_strings_remain_case_sensitive_and_missing_bools_do_not_match() {
        let graph = sample_graph();
        let QueryResult::Nodes(exact) =
            execute_query(&graph, "nodes(description=\"Tier 1 operator\")").unwrap()
        else {
            panic!("expected node result");
        };
        assert_eq!(exact.len(), 1);
        let QueryResult::Nodes(wrong_case) =
            execute_query(&graph, "nodes(description=\"tier 1 operator\")").unwrap()
        else {
            panic!("expected node result");
        };
        assert!(wrong_case.is_empty());
        let QueryResult::Nodes(missing) =
            execute_query(&graph, "nodes(nonexistent=false)").unwrap()
        else {
            panic!("expected node result");
        };
        assert!(missing.is_empty());
    }

    #[test]
    fn tierzero_alias_matches_native_and_cypher_flag_queries() {
        let mut builder = GraphBuilder::new();
        let mut privileged = NodeDraft::new(NodeKind::User, "ADMIN@CORP.LOCAL");
        privileged.flags.set(NodeFlags::TIER_ZERO, true);
        builder.add_or_get_node(privileged).unwrap();
        builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "USER@CORP.LOCAL"))
            .unwrap();
        let graph = builder.finish().unwrap();

        let QueryResult::Nodes(native_true) =
            execute_query(&graph, "nodes(kind=User, tierzero=true)").unwrap()
        else {
            panic!("expected node result");
        };
        assert_eq!(native_true.len(), 1);
        assert_eq!(graph.node_name(native_true[0]), "ADMIN@CORP.LOCAL");
        let QueryResult::Nodes(high_value) =
            execute_query(&graph, "nodes(kind=User, highvalue=true)").unwrap()
        else {
            panic!("expected node result");
        };
        assert_eq!(high_value, native_true);

        let QueryResult::Nodes(native_false) =
            execute_query(&graph, "nodes(kind=User, tierzero=false)").unwrap()
        else {
            panic!("expected node result");
        };
        assert_eq!(native_false.len(), 1);
        assert_eq!(graph.node_name(native_false[0]), "USER@CORP.LOCAL");

        let QueryResult::Nodes(cypher) =
            execute_query(&graph, "MATCH (u:User) WHERE u.tierzero = true RETURN u").unwrap()
        else {
            panic!("expected node result");
        };
        assert_eq!(cypher, native_true);
    }

    #[test]
    fn tierzero_and_highvalue_queries_include_recursive_privileged_members() {
        let mut builder = GraphBuilder::new();
        let mut privileged_group = NodeDraft::new(NodeKind::Group, "PRIVILEGED@CORP.LOCAL");
        privileged_group.flags.set(NodeFlags::TIER_ZERO, true);
        let privileged_group = builder.add_or_get_node(privileged_group).unwrap();
        let nested_group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "NESTED@CORP.LOCAL"))
            .unwrap();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "USER@CORP.LOCAL"))
            .unwrap();
        for (source, target) in [(user, nested_group), (nested_group, privileged_group)] {
            builder
                .add_edge(
                    source,
                    target,
                    EdgeKind::MemberOf,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        let graph = builder.finish().unwrap();

        for query in [
            "nodes(kind=User, tierzero=true)",
            "nodes(kind=User, highvalue=true)",
            "MATCH (u:User) WHERE u.tierzero = true RETURN u",
            "MATCH (u:User) WHERE u.highvalue = true RETURN u",
        ] {
            let QueryResult::Nodes(nodes) = execute_query(&graph, query).unwrap() else {
                panic!("expected node result");
            };
            assert_eq!(
                nodes,
                vec![user],
                "query should include nested member: {query}"
            );
        }
    }

    #[test]
    fn native_numeric_comparisons_support_typed_values_and_numeric_strings() {
        let mut builder = GraphBuilder::new();
        let signed_key = builder.intern("signed").unwrap();
        let unsigned_key = builder.intern("unsigned").unwrap();
        let float_key = builder.intern("ratio").unwrap();
        let string_key = builder.intern("numericstring").unwrap();
        let string_value = builder.intern("42").unwrap();
        let mut node = NodeDraft::new(NodeKind::User, "NUMERIC@CORP.LOCAL");
        node.props.insert(signed_key, PropertyValue::I64(-5));
        node.props
            .insert(unsigned_key, PropertyValue::U64(u64::MAX));
        node.props.insert(float_key, PropertyValue::F64(2.5));
        node.props
            .insert(string_key, PropertyValue::String(string_value));
        builder.add_or_get_node(node).unwrap();
        let graph = builder.finish().unwrap();

        for query in [
            "nodes(signed<-4)",
            "nodes(signed<=-5)",
            "nodes(unsigned>9223372036854775807)",
            "nodes(unsigned>=18446744073709551615)",
            "nodes(ratio>2.49)",
            "nodes(ratio<=2.5)",
            "nodes(numericstring>4.1e1)",
        ] {
            let QueryResult::Nodes(nodes) = execute_query(&graph, query).unwrap() else {
                panic!("expected node result for {query}");
            };
            assert_eq!(nodes.len(), 1, "query should match: {query}");
        }
        let QueryResult::Nodes(nodes) = execute_query(&graph, "nodes(numericstring<42)").unwrap()
        else {
            panic!("expected node result");
        };
        assert!(nodes.is_empty());
    }

    #[test]
    fn native_numeric_comparisons_reject_invalid_literals_and_unsupported_functions() {
        let graph = sample_graph();
        for query in [
            "nodes(description>operator)",
            "nodes(description>NaN)",
            "nodes(description>inf)",
            "nodes(limit>=1)",
            "nodes(kind>1)",
            "edges(id>1)",
            "path(from=alice, to=bob, max_depth>1)",
        ] {
            assert!(
                execute_query(&graph, query).is_err(),
                "query should fail: {query}"
            );
        }

        let QueryResult::Nodes(missing) = execute_query(&graph, "nodes(nonexistent>1)").unwrap()
        else {
            panic!("expected node result");
        };
        assert!(missing.is_empty());
        let QueryResult::Nodes(nonnumeric) = execute_query(&graph, "nodes(description>1)").unwrap()
        else {
            panic!("expected node result");
        };
        assert!(nonnumeric.is_empty());
    }

    #[test]
    fn native_operator_parser_preserves_precedence_and_quoted_text() {
        assert_eq!(
            parse_predicate("score>=10").unwrap().op,
            PredicateOp::GreaterThanOrEqual
        );
        assert_eq!(
            parse_predicate("score<=10").unwrap().op,
            PredicateOp::LessThanOrEqual
        );
        let exact = parse_predicate("description=\"a>=b < c\"").unwrap();
        assert_eq!(exact.op, PredicateOp::Eq);
        assert_eq!(exact.value, "a>=b < c");
        let contains = parse_predicate("description~=\"a>b\"").unwrap();
        assert_eq!(contains.op, PredicateOp::Contains);
        assert_eq!(contains.value, "a>b");
    }

    #[test]
    fn cypher_numeric_comparisons_support_nodes_edges_and_numeric_strings() {
        let mut builder = GraphBuilder::new();
        let count_key = builder.intern("count").unwrap();
        let weight_key = builder.intern("weight").unwrap();
        let string_number = builder.intern("12.5").unwrap();
        let mut source = NodeDraft::new(NodeKind::User, "SOURCE@CORP.LOCAL");
        source
            .props
            .insert(count_key, PropertyValue::String(string_number));
        let source = builder.add_or_get_node(source).unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "TARGET@CORP.LOCAL"))
            .unwrap();
        let mut edge_props = BTreeMap::new();
        edge_props.insert(weight_key, PropertyValue::I64(-2));
        builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                edge_props,
            )
            .unwrap();
        let graph = builder.finish().unwrap();

        let QueryResult::Nodes(nodes) =
            execute_query(&graph, "MATCH (u:User) WHERE u.count >= 12.5 RETURN u").unwrap()
        else {
            panic!("expected node result");
        };
        assert_eq!(nodes, vec![source]);

        let QueryResult::Nodes(exact_nodes) =
            execute_query(&graph, "MATCH (u:User) WHERE u.count = 12.5 RETURN u").unwrap()
        else {
            panic!("expected node result");
        };
        assert_eq!(exact_nodes, vec![source]);

        let QueryResult::Edges(edges) = execute_query(
            &graph,
            "MATCH (u:User)-[r:GenericAll]->(g:Group) WHERE r.weight < -1 RETURN r",
        )
        .unwrap() else {
            panic!("expected edge result");
        };
        assert_eq!(edges.len(), 1);

        let QueryResult::Edges(exact_edges) = execute_query(
            &graph,
            "MATCH (u:User)-[r:GenericAll]->(g:Group) WHERE r.weight = -2 RETURN r",
        )
        .unwrap() else {
            panic!("expected edge result");
        };
        assert_eq!(exact_edges.len(), 1);

        let QueryResult::Paths(paths) = execute_query(
            &graph,
            "MATCH p=(u:User)-[*1..1]->(g:Group) WHERE nodes(p)[0].count >= 12.5 RETURN p",
        )
        .unwrap() else {
            panic!("expected path result");
        };
        assert_eq!(paths.len(), 1);
    }

    #[test]
    fn cypher_numeric_comparisons_reject_nonfinite_or_nonnumeric_literals() {
        let graph = sample_graph();
        for query in [
            "MATCH (u:User) WHERE u.id > NaN RETURN u",
            "MATCH (u:User) WHERE u.id <= nope RETURN u",
        ] {
            assert!(
                execute_query(&graph, query).is_err(),
                "query should fail: {query}"
            );
        }
    }

    #[test]
    fn inserts_native_filter_at_argument_boundaries() {
        let inserted = insert_node_filter(
            "nodes(kind=User)",
            "nodes(kind=User".chars().count(),
            NodeKind::User,
            "samaccountname",
            QueryLiteral::String("PEDRO".to_owned()),
        )
        .unwrap();
        assert_eq!(inserted.query, "nodes(kind=User, samaccountname=\"PEDRO\")");
        assert_eq!(
            inserted.cursor,
            "nodes(kind=User, samaccountname=\"PEDRO\"".chars().count()
        );

        let at_start = insert_node_filter(
            "nodes(kind=User)",
            "nodes(".chars().count(),
            NodeKind::User,
            "enabled",
            QueryLiteral::Bool(true),
        )
        .unwrap();
        assert_eq!(at_start.query, "nodes(enabled=true, kind=User)");
        assert!(insert_node_filter(
            "nodes(kind=User)",
            "nodes(ki".chars().count(),
            NodeKind::User,
            "enabled",
            QueryLiteral::Bool(true),
        )
        .is_err());
    }

    #[test]
    fn inserted_literals_round_trip_escaped_quotes_and_backslashes() {
        let value = "A, \"quoted\" \\\\ value";
        let inserted = insert_node_filter(
            "nodes()",
            "nodes(".chars().count(),
            NodeKind::User,
            "description",
            QueryLiteral::String(value.to_owned()),
        )
        .unwrap();
        let (_, args) = parse_function(&inserted.query).unwrap();
        let predicates = parse_predicates(&args).unwrap();
        assert_eq!(predicates[0].value, value);
    }

    #[test]
    fn inserts_cypher_filter_using_matching_variable() {
        let query = "MATCH (u:User)-[:MemberOf]->(g:Group) RETURN u";
        let inserted = insert_node_filter(
            query,
            query.chars().count(),
            NodeKind::User,
            "samaccountname",
            QueryLiteral::String("PEDRO".to_owned()),
        )
        .unwrap();
        assert_eq!(
            inserted.query,
            "MATCH (u:User)-[:MemberOf]->(g:Group) WHERE u.samaccountname = 'PEDRO' RETURN u"
        );

        let query = "MATCH (u:User) WHERE u.enabled = true RETURN u";
        let cursor = query.find(" RETURN").unwrap();
        let inserted = insert_node_filter(
            query,
            query[..cursor].chars().count(),
            NodeKind::User,
            "description",
            QueryLiteral::String("operator".to_owned()),
        )
        .unwrap();
        assert!(inserted
            .query
            .contains("u.enabled = true AND u.description = 'operator'"));

        let query = "MATCH (u:User) RETURN u";
        let inserted = insert_node_filter(
            query,
            query.chars().count(),
            NodeKind::User,
            "description",
            QueryLiteral::String("O'Brien AND Sons".to_owned()),
        )
        .unwrap();
        parse_cypher_query(&inserted.query).unwrap();
    }

    #[test]
    fn cypher_filter_insertion_rejects_ambiguous_or_unnamed_nodes() {
        assert!(insert_node_filter(
            "MATCH (u:User)-[:MemberOf]->(g:Group) RETURN u",
            0,
            NodeKind::Computer,
            "name",
            QueryLiteral::String("x".to_owned()),
        )
        .is_err());
        assert!(insert_node_filter(
            "MATCH (:User) RETURN nodes",
            0,
            NodeKind::User,
            "name",
            QueryLiteral::String("x".to_owned()),
        )
        .is_err());
    }

    #[test]
    fn splits_nested_arguments() {
        let parts = split_top_level(
            "from=node(\"alice, bob\"), to=tier0(), kind in [GenericAll, WriteDacl]",
            ',',
        );
        assert_eq!(parts.len(), 3);
    }

    #[test]
    fn cypher_matches_nodes_by_kind_and_where() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH (u:User) WHERE u.enabled = true RETURN u LIMIT 5",
        )
        .unwrap();
        let QueryResult::Nodes(nodes) = result else {
            panic!("expected node result");
        };
        assert_eq!(nodes.len(), 1);
        assert_eq!(graph.node_name(nodes[0]), "ALICE@CORP.LOCAL");
    }

    #[test]
    fn cypher_false_predicate_does_not_match_missing_property() {
        let mut builder = GraphBuilder::new();
        let smb_signing = builder.intern("smbsigning").unwrap();
        builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "UNKNOWN.CORP.LOCAL"))
            .unwrap();

        let mut unsigned = NodeDraft::new(NodeKind::Computer, "UNSIGNED.CORP.LOCAL");
        unsigned
            .props
            .insert(smb_signing, PropertyValue::Bool(false));
        builder.add_or_get_node(unsigned).unwrap();

        let mut signed = NodeDraft::new(NodeKind::Computer, "SIGNED.CORP.LOCAL");
        signed.props.insert(smb_signing, PropertyValue::Bool(true));
        builder.add_or_get_node(signed).unwrap();

        let graph = builder.finish().unwrap();
        let result = execute_query(
            &graph,
            "MATCH (c:Computer) WHERE c.smbsigning = false RETURN c LIMIT 1000",
        )
        .unwrap();
        let QueryResult::Nodes(nodes) = result else {
            panic!("expected node result");
        };

        assert_eq!(nodes.len(), 1);
        assert_eq!(graph.node_name(nodes[0]), "UNSIGNED.CORP.LOCAL");
    }

    #[test]
    fn cypher_matches_edges_by_kind_and_target_predicate() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH (u:User)-[r:MemberOf]->(g:Group) WHERE g.name CONTAINS \"DOMAIN ADMINS\" RETURN r",
        )
        .unwrap();
        let QueryResult::Edges(edges) = result else {
            panic!("expected edge result");
        };
        assert_eq!(edges.len(), 1);
        assert_eq!(graph.edge(edges[0]).unwrap().kind, EdgeKind::MemberOf);
    }

    #[test]
    fn cypher_shortest_path_returns_paths() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH p=shortestPath((u:User)-[*1..3]->(g:Group)) WHERE u.name CONTAINS \"ALICE\" AND g.name CONTAINS \"DOMAIN ADMINS\" RETURN p LIMIT 1",
        )
        .unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].length, 2);
    }

    #[test]
    fn cypher_variable_length_path_can_return_edges() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH p=(u:User)-[*1..2]->(g:Group) WHERE g.name CONTAINS \"DOMAIN ADMINS\" RETURN edges LIMIT 5",
        )
        .unwrap();
        let QueryResult::Edges(edges) = result else {
            panic!("expected edge result");
        };
        assert!(!edges.is_empty());
    }

    #[test]
    fn cypher_wrapped_path_assignment_returns_paths() {
        let graph = sample_graph();
        let result = execute_query(&graph, "MATCH p=((n)-[r:WriteSPN]->(m)) RETURN p").unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].steps[0].kind, EdgeKind::WriteSPN);
    }

    #[test]
    fn cypher_node_property_map_filters_path_start() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH p=((u:User {name:\"ALICE@CORP.LOCAL\"})-[r:MemberOf*1..]->(g:Group)) RETURN p",
        )
        .unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert!(!paths.is_empty());
        assert!(paths
            .iter()
            .all(|path| graph.node_name(path.nodes[0]) == "ALICE@CORP.LOCAL"));
    }

    #[test]
    fn cypher_nodes_function_predicate_filters_path_nodes() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH p=(n:User)-[r1:MemberOf*1..]->(g:Group) WHERE nodes(p)[1].name CONTAINS 'ITSECURITY' RETURN p",
        )
        .unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert!(!paths.is_empty());
        assert!(paths
            .iter()
            .all(|path| graph.node_name(path.nodes[1]).contains("ITSECURITY")));
    }

    #[test]
    fn cypher_nodes_function_regex_filters_path_nodes() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH p=(n:User)-[r1:MemberOf*1..]->(g:Group) WHERE nodes(p)[1].name =~ '(?i)itsecurity.*' RETURN p",
        )
        .unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert!(!paths.is_empty());
    }

    #[test]
    fn cypher_shortest_path_accepts_not_variable_compare_and_target_map() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH p=shortestPath((n)-[*1..]->(m:Group {name:\"DOMAIN ADMINS@CORP.LOCAL\"})) WHERE NOT n=m RETURN p",
        )
        .unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert!(!paths.is_empty());
        assert!(
            paths
                .iter()
                .all(|path| graph.node_name(*path.nodes.last().unwrap())
                    == "DOMAIN ADMINS@CORP.LOCAL")
        );
    }

    #[test]
    fn cypher_relationship_alternatives_and_starts_with_return_paths() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH p=(g:Group)-[r:Owns|WriteDacl|GenericAll]->(c:Computer) WHERE g.name STARTS WITH \"DOMAIN ADMINS\" RETURN p",
        )
        .unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].steps[0].kind, EdgeKind::Owns);
    }

    #[test]
    fn cypher_property_returns_rows() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH (u:User) WHERE u.description IS NOT NULL RETURN u.name,u.description",
        )
        .unwrap();
        let QueryResult::Rows(rows) = result else {
            panic!("expected row result");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0][0],
            ("u.name".to_owned(), "ALICE@CORP.LOCAL".to_owned())
        );
        assert_eq!(
            rows[0][1],
            ("u.description".to_owned(), "Tier 1 operator".to_owned())
        );
    }

    #[test]
    fn cypher_bloodhound_domain_admins_reverse_memberof_query_returns_paths() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH p = (t:Group)<-[:MemberOf*1..]-(a) WHERE (a:User or a:Computer) and t.objectid ENDS WITH '-512' RETURN p LIMIT 1000",
        )
        .unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().all(|path| {
            graph.node_name(*path.nodes.last().unwrap()) == "DOMAIN ADMINS@CORP.LOCAL"
        }));
    }

    #[test]
    fn cypher_open_ended_memberof_range_reaches_deep_domain_admins() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "DEEP.USER@CORP.LOCAL"))
            .unwrap();
        let mut admins = NodeDraft::new(NodeKind::Group, "DOMAIN ADMINS@CORP.LOCAL");
        admins.object_id = Some("S-1-5-21-1-512".to_owned());
        let admins = builder.add_or_get_node(admins).unwrap();

        let mut previous = user;
        for depth in 0..10 {
            let group = builder
                .add_or_get_node(NodeDraft::new(
                    NodeKind::Group,
                    format!("NESTED-{depth}@CORP.LOCAL"),
                ))
                .unwrap();
            builder
                .add_edge(
                    previous,
                    group,
                    EdgeKind::MemberOf,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
            previous = group;
        }
        builder
            .add_edge(
                previous,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();

        let graph = builder.finish().unwrap();
        let result = execute_query(
            &graph,
            "MATCH p = (t:Group)<-[:MemberOf*1..]-(a) WHERE (a:User or a:Computer) and t.objectid ENDS WITH '-512' RETURN p LIMIT 1000",
        )
        .unwrap();
        let QueryResult::Paths(paths) = result else {
            panic!("expected path result");
        };
        assert_eq!(paths.len(), 1);
        assert_eq!(graph.node_name(paths[0].nodes[0]), "DEEP.USER@CORP.LOCAL");
        assert_eq!(
            graph.node_name(*paths[0].nodes.last().unwrap()),
            "DOMAIN ADMINS@CORP.LOCAL"
        );
        assert_eq!(paths[0].steps.len(), 11);
    }

    #[test]
    fn cypher_boolean_edge_fields_match_flags() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH (s)-[r:MemberOf]->(t) WHERE r.inherited = false RETURN r",
        )
        .unwrap();
        let QueryResult::Edges(edges) = result else {
            panic!("expected edge result");
        };
        assert_eq!(edges.len(), 3);
    }

    #[test]
    fn cypher_not_negates_contains_instead_of_becoming_not_equal() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH (u:User) WHERE NOT u.name CONTAINS 'ALICE' RETURN u",
        )
        .unwrap();
        let QueryResult::Nodes(nodes) = result else {
            panic!("expected node result");
        };
        assert_eq!(nodes.len(), 1);
        assert_eq!(graph.node_name(nodes[0]), "BOB@CORP.LOCAL");
    }

    #[test]
    fn cypher_nested_and_or_uses_standard_precedence() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH (s)-[r:MemberOf]->(t) WHERE (s.name CONTAINS 'ALICE' AND t.name CONTAINS 'ITSECURITY') OR (s.name CONTAINS 'BOB' AND t.name CONTAINS 'DOMAIN ADMINS') RETURN r",
        )
        .unwrap();
        let QueryResult::Edges(edges) = result else {
            panic!("expected edge result");
        };
        assert_eq!(edges.len(), 2);
    }

    #[test]
    fn cypher_cross_variable_and_edge_or_evaluate_complete_binding() {
        let graph = sample_graph();
        let cross_variable = execute_query(
            &graph,
            "MATCH (s)-[r:MemberOf]->(t) WHERE s.name CONTAINS 'ALICE' OR t.name CONTAINS 'DOMAIN ADMINS' RETURN r",
        )
        .unwrap();
        let QueryResult::Edges(cross_variable) = cross_variable else {
            panic!("expected edge result");
        };
        assert_eq!(cross_variable.len(), 3);

        let edge_or = execute_query(
            &graph,
            "MATCH (s)-[r:MemberOf]->(t) WHERE r.inherited = true OR r.inherited = false RETURN r",
        )
        .unwrap();
        let QueryResult::Edges(edge_or) = edge_or else {
            panic!("expected edge result");
        };
        assert_eq!(edge_or.len(), 3);
    }

    #[test]
    fn cypher_effective_flags_are_consistent_in_where_null_checks_and_return() {
        let graph = sample_graph();
        let result = execute_query(
            &graph,
            "MATCH (u:User) WHERE u.tierzero = true RETURN u.name, u.tierzero",
        )
        .unwrap();
        let QueryResult::Rows(rows) = result else {
            panic!("expected row result");
        };
        assert_eq!(rows.len(), 2);
        assert!(rows
            .iter()
            .all(|row| row[1] == ("u.tierzero".to_owned(), "true".to_owned())));

        let null_result =
            execute_query(&graph, "MATCH (u:User) WHERE u.tierzero IS NULL RETURN u").unwrap();
        let QueryResult::Nodes(null_nodes) = null_result else {
            panic!("expected node result");
        };
        assert!(null_nodes.is_empty());
    }

    #[test]
    fn native_and_cypher_isdc_use_effective_group_membership() {
        let mut builder = GraphBuilder::new();
        let dc = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "DC01.CORP.LOCAL"))
            .unwrap();
        let mut dc_group = NodeDraft::new(NodeKind::Group, "RENAMED@CORP.LOCAL");
        dc_group.sid = Some("S-1-5-21-1-516".to_owned());
        let dc_group = builder.add_or_get_node(dc_group).unwrap();
        builder
            .add_edge(
                dc,
                dc_group,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();

        let QueryResult::Nodes(native) =
            execute_query(&graph, "nodes(kind=Computer, isdc=true)").unwrap()
        else {
            panic!("expected node result");
        };
        assert_eq!(native, vec![dc]);

        let QueryResult::Nodes(cypher) = execute_query(
            &graph,
            "MATCH (c:Computer) WHERE c.domaincontroller = true RETURN c",
        )
        .unwrap() else {
            panic!("expected node result");
        };
        assert_eq!(cypher, vec![dc]);
    }
}
