use abh_graph::{Graph, GraphBuilder, GraphError, NodeDraft};
use abh_schema::{is_sid, EdgeFlags, EdgeKind, NodeFlags, NodeId, NodeKind, PropertyValue};
use anyhow::{bail, Context, Result};
use rayon::ThreadPoolBuilder;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tracing::{debug, info, warn};
use zip::ZipArchive;

const DEFAULT_MAX_ZIP_ENTRIES: usize = 4096;
const DEFAULT_MAX_TOTAL_DECOMPRESSED: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_MAX_ENTRY_DECOMPRESSED: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct IngestOptions {
    pub strict: bool,
    pub allow_unknown: bool,
    pub threads: Option<usize>,
    pub source_name: Option<String>,
    pub progress: bool,
    pub max_zip_entries: usize,
    pub max_total_decompressed: u64,
    pub max_entry_decompressed: u64,
}

impl Default for IngestOptions {
    fn default() -> Self {
        Self {
            strict: false,
            allow_unknown: true,
            threads: None,
            source_name: None,
            progress: false,
            max_zip_entries: DEFAULT_MAX_ZIP_ENTRIES,
            max_total_decompressed: DEFAULT_MAX_TOTAL_DECOMPRESSED,
            max_entry_decompressed: DEFAULT_MAX_ENTRY_DECOMPRESSED,
        }
    }
}

#[derive(Debug, Error)]
pub enum IngestError {
    #[error("unsupported input format: {0}")]
    UnsupportedInput(String),
    #[error("input archive has too many entries: {0}")]
    TooManyEntries(usize),
    #[error("input archive exceeds decompressed size limit: {0} bytes")]
    ArchiveTooLarge(u64),
    #[error("zip entry {name} exceeds decompressed size limit: {size} bytes")]
    EntryTooLarge { name: String, size: u64 },
    #[error("unsupported SharpHound collection type: {0}")]
    UnsupportedCollection(String),
    #[error("unknown edge kind in strict mode: {0}")]
    UnknownEdgeKind(String),
    #[error("unknown node kind in strict mode: {0}")]
    UnknownNodeKind(String),
}

#[derive(Debug, Clone)]
struct RawCollection {
    source_file: String,
    collection_type: String,
    version: Option<u64>,
    data: Vec<Value>,
}

pub fn ingest_path(path: impl AsRef<Path>, options: &IngestOptions) -> Result<Graph> {
    ingest_paths(&[path.as_ref().to_owned()], options)
}

pub fn ingest_paths(paths: &[PathBuf], options: &IngestOptions) -> Result<Graph> {
    if let Some(threads) = options.threads {
        let _ = ThreadPoolBuilder::new().num_threads(threads).build_global();
    }

    if paths.is_empty() {
        bail!("at least one BloodHound JSON file, directory, or ZIP input is required");
    }

    let mut collections = Vec::new();
    for path in paths {
        let path_collections = read_collections(path, options)?;
        if path_collections.is_empty() {
            bail!(
                "no supported BloodHound JSON collections found in {}",
                path.display()
            );
        }
        collections.extend(path_collections);
    }
    info!(collections = collections.len(), "loaded input collections");

    let mut builder = GraphBuilder::new();
    for collection in &collections {
        ingest_nodes(collection, &mut builder, options)
            .with_context(|| format!("normalizing nodes from {}", collection.source_file))?;
    }
    for collection in &collections {
        ingest_edges(collection, &mut builder, options)
            .with_context(|| format!("normalizing edges from {}", collection.source_file))?;
    }
    let graph = builder.finish().context("building graph indexes")?;
    info!(
        nodes = graph.nodes.len(),
        edges = graph.edges.len(),
        strings = graph.strings.strings().len(),
        "finished graph normalization"
    );
    Ok(graph)
}

/// Build the cache manifest provenance entries for one or more ingestion inputs.
pub fn ingest_source_files(inputs: &[PathBuf], source_name: Option<&str>) -> Vec<String> {
    if inputs.len() == 1 {
        return vec![source_name
            .map(str::to_owned)
            .unwrap_or_else(|| inputs[0].display().to_string())];
    }
    inputs
        .iter()
        .map(|input| {
            source_name
                .map(|name| format!("{name}: {}", input.display()))
                .unwrap_or_else(|| input.display().to_string())
        })
        .collect()
}

fn read_collections(path: &Path, options: &IngestOptions) -> Result<Vec<RawCollection>> {
    if path.is_dir() {
        read_directory_collections(path)
    } else if is_zip_path(path) {
        read_zip_collections(path, options)
    } else if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("ndjson"))
    {
        read_json_collections(path)
    } else {
        Err(IngestError::UnsupportedInput(path.display().to_string()).into())
    }
}

fn read_directory_collections(path: &Path) -> Result<Vec<RawCollection>> {
    let entries = fs::read_dir(path)
        .with_context(|| format!("reading input directory {}", path.display()))?;
    let mut json_paths = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("reading input directory {}", path.display()))?;
        let entry_path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("reading directory entry {}", entry_path.display()))?;
        if file_type.is_file() && is_json_path(&entry_path) {
            json_paths.push(entry_path);
        } else {
            debug!(entry = %entry_path.display(), "skipping non-json directory entry");
        }
    }
    json_paths.sort();

    let mut collections = Vec::new();
    for json_path in json_paths {
        let mut found = read_json_collections(&json_path)
            .with_context(|| format!("loading JSON input {}", json_path.display()))?;
        collections.append(&mut found);
    }
    Ok(collections)
}

fn read_json_collections(path: &Path) -> Result<Vec<RawCollection>> {
    let mut bytes = Vec::new();
    BufReader::new(
        File::open(path).with_context(|| format!("opening JSON input {}", path.display()))?,
    )
    .read_to_end(&mut bytes)
    .with_context(|| format!("reading JSON input {}", path.display()))?;
    let value = parse_json_bytes(&bytes)
        .with_context(|| format!("parsing JSON input {}", path.display()))?;
    collections_from_value(
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("input.json"),
        value,
    )
}

fn is_json_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

fn is_zip_path(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
}

fn read_zip_collections(path: &Path, options: &IngestOptions) -> Result<Vec<RawCollection>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut zip = ZipArchive::new(BufReader::new(file))
        .with_context(|| format!("reading ZIP archive {}", path.display()))?;
    if zip.len() > options.max_zip_entries {
        return Err(IngestError::TooManyEntries(zip.len()).into());
    }

    let mut total = 0u64;
    let mut collections = Vec::new();
    for idx in 0..zip.len() {
        let mut entry = zip.by_index(idx)?;
        let name = entry.name().to_owned();
        if !name.to_ascii_lowercase().ends_with(".json") {
            debug!(entry = name, "skipping non-json zip entry");
            continue;
        }
        let size = entry.size();
        if size > options.max_entry_decompressed {
            return Err(IngestError::EntryTooLarge { name, size }.into());
        }
        total = total.saturating_add(size);
        if total > options.max_total_decompressed {
            return Err(IngestError::ArchiveTooLarge(total).into());
        }

        let mut bytes = Vec::with_capacity(size.min(16 * 1024 * 1024) as usize);
        entry
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading zip entry {}", name))?;
        let value: Value =
            parse_json_bytes(&bytes).with_context(|| format!("parsing JSON zip entry {}", name))?;
        match collections_from_value(&name, value) {
            Ok(mut found) => collections.append(&mut found),
            Err(error) if options.strict => return Err(error),
            Err(error) => warn!(entry = name, error = %error, "skipping unsupported collection"),
        }
    }
    Ok(collections)
}

fn parse_json_bytes(bytes: &[u8]) -> serde_json::Result<Value> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    serde_json::from_slice(bytes)
}

fn collection_from_value(source_file: &str, value: Value) -> Result<RawCollection> {
    if looks_like_opengraph(&value) {
        return Err(IngestError::UnsupportedCollection(format!(
            "{source_file}: OpenGraph split required"
        ))
        .into());
    }

    if let Some(data) = value.get("data").and_then(Value::as_array) {
        let collection_type = value
            .get("meta")
            .and_then(|meta| meta.get("type"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| infer_collection_type(source_file))
            .ok_or_else(|| IngestError::UnsupportedCollection(source_file.to_owned()))?;
        let version = value
            .get("meta")
            .and_then(|meta| meta.get("version"))
            .and_then(Value::as_u64);
        return Ok(RawCollection {
            source_file: source_file.to_owned(),
            collection_type,
            version,
            data: data.clone(),
        });
    }

    if let Some(data) = value.as_array() {
        let collection_type = infer_collection_type(source_file)
            .ok_or_else(|| IngestError::UnsupportedCollection(source_file.to_owned()))?;
        return Ok(RawCollection {
            source_file: source_file.to_owned(),
            collection_type,
            version: None,
            data: data.clone(),
        });
    }

    Err(IngestError::UnsupportedCollection(source_file.to_owned()).into())
}

fn collections_from_value(source_file: &str, value: Value) -> Result<Vec<RawCollection>> {
    if let Some((nodes, edges)) = extract_opengraph(&value) {
        return Ok(vec![
            RawCollection {
                source_file: source_file.to_owned(),
                collection_type: "opengraph_nodes".to_owned(),
                version: None,
                data: nodes.clone(),
            },
            RawCollection {
                source_file: source_file.to_owned(),
                collection_type: "opengraph_edges".to_owned(),
                version: None,
                data: edges.clone(),
            },
        ]);
    }
    Ok(vec![collection_from_value(source_file, value)?])
}

fn looks_like_opengraph(value: &Value) -> bool {
    extract_opengraph(value).is_some()
}

fn extract_opengraph(value: &Value) -> Option<(&Vec<Value>, &Vec<Value>)> {
    let candidates = [
        value.as_object(),
        value.get("graph").and_then(Value::as_object),
        value.get("data").and_then(Value::as_object),
    ];
    for candidate in candidates.into_iter().flatten() {
        let nodes = candidate
            .get("nodes")
            .or_else(|| candidate.get("Nodes"))
            .and_then(Value::as_array);
        let edges = candidate
            .get("edges")
            .or_else(|| candidate.get("Edges"))
            .or_else(|| candidate.get("relationships"))
            .or_else(|| candidate.get("Relationships"))
            .and_then(Value::as_array);
        if let (Some(nodes), Some(edges)) = (nodes, edges) {
            return Some((nodes, edges));
        }
    }
    None
}

fn infer_collection_type(source_file: &str) -> Option<String> {
    let lower = source_file.to_ascii_lowercase();
    for candidate in [
        "users",
        "groups",
        "computers",
        "domains",
        "containers",
        "gpos",
        "ous",
        "certtemplates",
        "cert_templates",
        "certificatetemplates",
        "certificates",
        "enterprise cas",
        "enterprisecas",
        "rootcas",
        "aiacas",
        "ntauthstores",
        "azureusers",
        "azusers",
        "azuregroups",
        "azgroups",
        "azureapps",
        "azapps",
        "azureapplications",
        "azserviceprincipals",
        "azureserviceprincipals",
        "azureroles",
        "azroles",
        "azuretenants",
        "aztenants",
    ] {
        let token = candidate.replace(' ', "");
        if lower.contains(&token) {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn ingest_nodes(
    collection: &RawCollection,
    builder: &mut GraphBuilder,
    options: &IngestOptions,
) -> Result<()> {
    if collection.collection_type == "opengraph_edges" {
        return Ok(());
    }
    let kind = NodeKind::from_sharphound_type(&collection.collection_type);
    let opengraph_nodes = collection.collection_type == "opengraph_nodes";
    if kind == NodeKind::Unknown && !opengraph_nodes && options.strict {
        return Err(IngestError::UnknownNodeKind(collection.collection_type.clone()).into());
    }
    for object in &collection.data {
        let Some(map) = object.as_object() else {
            continue;
        };
        let props = properties(map);
        let kind = if opengraph_nodes {
            node_kind_from_object(map, kind)
        } else {
            kind
        };
        let object_id = string_field(map, "ObjectIdentifier")
            .or_else(|| string_field(map, "id"))
            .or_else(|| string_field(map, "ID"))
            .or_else(|| string_field(map, "objectid"))
            .or_else(|| string_field(map, "objectId"))
            .or_else(|| string_prop(props, "objectid"))
            .or_else(|| string_prop(props, "objectId"))
            .or_else(|| string_prop(props, "objectguid"))
            .or_else(|| string_prop(props, "id"))
            .or_else(|| string_prop(props, "sid"));
        let sid = string_prop(props, "sid")
            .or_else(|| string_prop(props, "objectsid"))
            .or_else(|| object_id.filter(|value| is_sid(value)));
        let dn = string_prop(props, "distinguishedname");
        let primary_name = string_prop(props, "name")
            .or_else(|| string_field(map, "name"))
            .or_else(|| string_field(map, "label"))
            .or_else(|| string_prop(props, "displayName"))
            .or_else(|| string_prop(props, "displayname"))
            .or_else(|| string_prop(props, "samaccountname"))
            .or(dn)
            .or(object_id)
            .unwrap_or("<unnamed>");
        let mut flags = node_flags(kind, primary_name, props, map);
        if map
            .get("IsDeleted")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            flags.set(NodeFlags::DELETED, true);
        }
        if map
            .get("IsACLProtected")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            flags.set(NodeFlags::ACL_PROTECTED, true);
        }

        let mut stored_props = BTreeMap::new();
        for (key, value) in props {
            if let Some(property) = json_value_to_property(builder, value)? {
                let key_id = builder.intern(key)?;
                stored_props.insert(key_id, property);
            }
        }
        add_top_level_scalar_props(builder, map, &mut stored_props)?;
        let source_key = builder.intern("source_file")?;
        let source_value = builder.intern(&collection.source_file)?;
        stored_props.insert(source_key, PropertyValue::String(source_value));
        if let Some(version) = collection.version {
            let version_key = builder.intern("schema_version")?;
            stored_props.insert(version_key, PropertyValue::U64(version));
        }

        let mut draft = NodeDraft::new(kind, primary_name);
        draft.object_id = object_id.map(str::to_owned);
        draft.sid = sid.map(str::to_owned);
        draft.distinguished_name = dn.map(str::to_owned);
        draft.flags = flags;
        draft.props = stored_props;
        builder
            .add_or_get_node(draft)
            .map_err(anyhow::Error::from)?;
    }
    Ok(())
}

fn ingest_edges(
    collection: &RawCollection,
    builder: &mut GraphBuilder,
    options: &IngestOptions,
) -> Result<()> {
    if collection.collection_type == "opengraph_nodes" {
        return Ok(());
    }
    if collection.collection_type == "opengraph_edges" {
        return ingest_opengraph_edges(collection, builder, options);
    }
    let current_kind = NodeKind::from_sharphound_type(&collection.collection_type);
    for object in &collection.data {
        let Some(map) = object.as_object() else {
            continue;
        };
        let Some(current_ref) = object_reference(map, current_kind) else {
            continue;
        };
        let current = resolve_ref(builder, &current_ref, options)?;
        ingest_members(
            builder,
            map,
            current,
            current_kind,
            &collection.source_file,
            options,
        )?;
        ingest_aces(builder, map, current, &collection.source_file, options)?;
        ingest_containment(builder, map, current, &collection.source_file, options)?;
        ingest_delegation(builder, map, current, &collection.source_file, options)?;
        ingest_sessions(builder, map, current, &collection.source_file, options)?;
        ingest_v5_computer_privileges(builder, map, current, &collection.source_file, options)?;
        ingest_gpo_changes(builder, map, current, &collection.source_file, options)?;
        ingest_local_groups(builder, map, current, &collection.source_file, options)?;
        ingest_user_rights(builder, map, current, &collection.source_file, options)?;
        ingest_special_identity_claims(
            builder,
            map,
            current,
            &current_ref,
            &collection.source_file,
        )?;
        ingest_trusts(builder, map, current, &collection.source_file, options)?;
        ingest_misc_relationships(builder, map, current, &collection.source_file, options)?;
        ingest_azure_relationships(
            builder,
            map,
            current,
            current_kind,
            &collection.source_file,
            options,
        )?;
    }
    Ok(())
}

fn node_kind_from_object(map: &Map<String, Value>, fallback: NodeKind) -> NodeKind {
    [
        "kind",
        "type",
        "label",
        "objectType",
        "ObjectType",
        "category",
    ]
    .iter()
    .filter_map(|key| string_field(map, key))
    .map(NodeKind::from_sharphound_type)
    .find(|kind| *kind != NodeKind::Unknown)
    .unwrap_or(fallback)
}

fn properties(map: &Map<String, Value>) -> &Map<String, Value> {
    map.get("Properties")
        .and_then(Value::as_object)
        .unwrap_or(map)
}

fn string_field<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn string_prop<'a>(props: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    props
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn bool_prop(props: &Map<String, Value>, key: &str) -> bool {
    json_prop_ci(props, key)
        .and_then(json_bool)
        .unwrap_or(false)
}

fn json_prop_ci<'a>(props: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    let normalized = normalize_property_key(key);
    props.iter().find_map(|(prop_key, value)| {
        (normalize_property_key(prop_key) == normalized).then_some(value)
    })
}

fn json_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::Number(value) => value
            .as_i64()
            .map(|value| value != 0)
            .or_else(|| value.as_u64().map(|value| value != 0))
            .or_else(|| {
                value
                    .as_f64()
                    .filter(|value| value.is_finite())
                    .map(|value| value != 0.0)
            }),
        Value::String(value) => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "y" => Some(true),
            "false" | "0" | "no" | "n" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn normalize_property_key(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn node_flags(
    kind: NodeKind,
    primary_name: &str,
    props: &Map<String, Value>,
    object: &Map<String, Value>,
) -> NodeFlags {
    let mut flags = NodeFlags::default();
    flags.set(NodeFlags::ENABLED, bool_prop(props, "enabled"));
    flags.set(NodeFlags::OWNED, bool_prop(props, "owned"));
    flags.set(NodeFlags::HIGH_VALUE, bool_prop(props, "highvalue"));
    flags.set(NodeFlags::KERBEROASTABLE, bool_prop(props, "hasspn"));
    flags.set(
        NodeFlags::ASREP_ROASTABLE,
        bool_prop(props, "dontreqpreauth"),
    );
    flags.set(NodeFlags::LAPS, bool_prop(props, "haslaps"));
    flags.set(
        NodeFlags::DOMAIN_CONTROLLER,
        bool_prop(props, "isdc")
            || json_prop_ci(object, "IsDC")
                .and_then(json_bool)
                .unwrap_or(false),
    );
    flags.set(
        NodeFlags::TIER_ZERO,
        bool_prop(props, "tierzero")
            || bool_prop(props, "tier0")
            || kind == NodeKind::Domain
            || flags.contains(NodeFlags::DOMAIN_CONTROLLER)
            || abh_schema::is_tier_zero_name(primary_name),
    );
    flags
}

fn add_top_level_scalar_props(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    stored_props: &mut BTreeMap<abh_schema::StringId, PropertyValue>,
) -> Result<()> {
    for key in ["ObjectIdentifier", "IsDeleted", "IsACLProtected", "IsDC"] {
        if let Some(raw) = map.get(key) {
            if let Some(value) = json_value_to_property(builder, raw)? {
                let key_id = builder.intern(key)?;
                stored_props.insert(key_id, value);
            }
        }
    }
    Ok(())
}

fn json_value_to_property(
    builder: &mut GraphBuilder,
    value: &Value,
) -> Result<Option<PropertyValue>, GraphError> {
    Ok(match value {
        Value::Null => None,
        Value::Bool(value) => Some(PropertyValue::Bool(*value)),
        Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                Some(PropertyValue::I64(value))
            } else if let Some(value) = value.as_u64() {
                Some(PropertyValue::U64(value))
            } else {
                value.as_f64().map(PropertyValue::F64)
            }
        }
        Value::String(value) => Some(PropertyValue::String(builder.intern(value)?)),
        Value::Array(_) | Value::Object(_) => {
            Some(PropertyValue::String(builder.intern(value.to_string())?))
        }
    })
}

#[derive(Debug, Clone)]
struct RefObject {
    object_id: String,
    kind: NodeKind,
}

fn object_reference(map: &Map<String, Value>, fallback_kind: NodeKind) -> Option<RefObject> {
    let object_id = string_field(map, "ObjectIdentifier")
        .or_else(|| string_field(map, "objectIdentifier"))
        .or_else(|| string_field(map, "id"))
        .or_else(|| string_field(map, "ID"))
        .or_else(|| string_field(map, "objectid"))
        .or_else(|| string_field(map, "objectId"))
        .or_else(|| string_field(map, "PrincipalSID"))
        .or_else(|| string_field(map, "UserSID"))
        .or_else(|| string_field(map, "ComputerSID"))
        .or_else(|| string_field(map, "TargetDomainSid"))
        .or_else(|| string_field(map, "GUID"))?;
    let kind = string_field(map, "ObjectType")
        .or_else(|| string_field(map, "PrincipalType"))
        .or_else(|| string_field(map, "kind"))
        .or_else(|| string_field(map, "type"))
        .or_else(|| string_field(map, "label"))
        .map(NodeKind::from_sharphound_type)
        .filter(|kind| *kind != NodeKind::Unknown)
        .unwrap_or(fallback_kind);
    Some(RefObject {
        object_id: object_id.to_owned(),
        kind,
    })
}

fn ingest_opengraph_edges(
    collection: &RawCollection,
    builder: &mut GraphBuilder,
    options: &IngestOptions,
) -> Result<()> {
    for edge in &collection.data {
        let Some(map) = edge.as_object() else {
            continue;
        };
        let Some(src_ref) = opengraph_endpoint(map, true) else {
            continue;
        };
        let Some(dst_ref) = opengraph_endpoint(map, false) else {
            continue;
        };
        let raw_kind = string_field(map, "kind")
            .or_else(|| string_field(map, "type"))
            .or_else(|| string_field(map, "label"))
            .or_else(|| string_field(map, "relationship"))
            .unwrap_or("Unknown");
        let kind = EdgeKind::from_right_name(raw_kind);
        if kind == EdgeKind::Unknown && options.strict {
            return Err(IngestError::UnknownEdgeKind(raw_kind.to_owned()).into());
        }
        let src = resolve_ref(builder, &src_ref, options)?;
        let dst = resolve_ref(builder, &dst_ref, options)?;
        let mut props = edge_props(builder, &collection.source_file, raw_kind)?;
        for (key, value) in map {
            if matches!(
                key.as_str(),
                "source"
                    | "src"
                    | "from"
                    | "start"
                    | "startNode"
                    | "target"
                    | "dst"
                    | "to"
                    | "end"
                    | "endNode"
            ) {
                continue;
            }
            if let Some(value) = json_value_to_property(builder, value)? {
                let key_id = builder.intern(key)?;
                props.insert(key_id, value);
            }
        }
        builder
            .add_edge(src, dst, kind, EdgeFlags::default(), props)
            .map_err(anyhow::Error::from)?;
    }
    Ok(())
}

fn opengraph_endpoint(map: &Map<String, Value>, source: bool) -> Option<RefObject> {
    let keys: &[&str] = if source {
        &[
            "source",
            "src",
            "from",
            "start",
            "startNode",
            "source_id",
            "sourceId",
        ]
    } else {
        &[
            "target",
            "dst",
            "to",
            "end",
            "endNode",
            "target_id",
            "targetId",
        ]
    };
    keys.iter()
        .filter_map(|key| map.get(*key))
        .find_map(|value| ref_from_value(value, NodeKind::Unknown))
}

fn ref_from_value(value: &Value, fallback_kind: NodeKind) -> Option<RefObject> {
    match value {
        Value::String(value) => Some(RefObject {
            object_id: value.clone(),
            kind: fallback_kind,
        }),
        Value::Object(map) => object_reference(map, fallback_kind),
        _ => None,
    }
}

fn resolve_ref(
    builder: &mut GraphBuilder,
    reference: &RefObject,
    options: &IngestOptions,
) -> Result<NodeId> {
    if let Some(id) = builder.get_node_by_identity(&reference.object_id) {
        return Ok(id);
    }
    if options.strict && !options.allow_unknown {
        bail!(
            "unresolved object reference in strict mode: {}",
            reference.object_id
        );
    }
    builder
        .ensure_placeholder_node(reference.kind, &reference.object_id)
        .map_err(anyhow::Error::from)
}

fn edge_props(
    builder: &mut GraphBuilder,
    source_file: &str,
    raw_kind: &str,
) -> Result<BTreeMap<abh_schema::StringId, PropertyValue>> {
    let mut props = BTreeMap::new();
    let source_key = builder.intern("source")?;
    let source_value = builder.intern(source_file)?;
    props.insert(source_key, PropertyValue::String(source_value));
    let raw_key = builder.intern("raw_kind")?;
    let raw_value = builder.intern(raw_kind)?;
    props.insert(raw_key, PropertyValue::String(raw_value));
    Ok(props)
}

fn add_edge_to_ref(
    builder: &mut GraphBuilder,
    src: NodeId,
    dst_ref: &RefObject,
    kind: EdgeKind,
    source_file: &str,
    raw_kind: &str,
    options: &IngestOptions,
) -> Result<()> {
    let dst = resolve_ref(builder, dst_ref, options)?;
    let props = edge_props(builder, source_file, raw_kind)?;
    builder
        .add_edge(src, dst, kind, EdgeFlags::default(), props)
        .map_err(anyhow::Error::from)?;
    Ok(())
}

fn add_ref_to_edge(
    builder: &mut GraphBuilder,
    src_ref: &RefObject,
    dst: NodeId,
    kind: EdgeKind,
    source_file: &str,
    raw_kind: &str,
    options: &IngestOptions,
) -> Result<()> {
    let src = resolve_ref(builder, src_ref, options)?;
    let props = edge_props(builder, source_file, raw_kind)?;
    builder
        .add_edge(src, dst, kind, EdgeFlags::default(), props)
        .map_err(anyhow::Error::from)?;
    Ok(())
}

fn ingest_members(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    current_kind: NodeKind,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    if !is_azure_node_kind(current_kind) {
        for member in map
            .get("Members")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(member_ref) = ref_from_value(member, NodeKind::Unknown) {
                add_ref_to_edge(
                    builder,
                    &member_ref,
                    current,
                    EdgeKind::MemberOf,
                    source_file,
                    "Members",
                    options,
                )?;
            }
        }
        for target in result_refs(map.get("MemberOf"), NodeKind::Group) {
            add_edge_to_ref(
                builder,
                current,
                &target,
                EdgeKind::MemberOf,
                source_file,
                "MemberOf",
                options,
            )?;
        }
    }
    if !is_azure_node_kind(current_kind) {
        if let Some(primary_group_sid) = string_field(map, "PrimaryGroupSID") {
            let group_ref = RefObject {
                object_id: primary_group_sid.to_owned(),
                kind: NodeKind::Group,
            };
            add_edge_to_ref(
                builder,
                current,
                &group_ref,
                EdgeKind::MemberOf,
                source_file,
                "PrimaryGroupSID",
                options,
            )?;
        }
    }
    Ok(())
}

fn ingest_aces(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    for ace in map
        .get("Aces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(ace_map) = ace.as_object() else {
            continue;
        };
        let Some(principal) = object_reference(ace_map, NodeKind::Unknown) else {
            continue;
        };
        let raw_kind = string_field(ace_map, "RightName").unwrap_or("Unknown");
        let kind = EdgeKind::from_right_name(raw_kind);
        if kind == EdgeKind::Unknown && options.strict {
            return Err(IngestError::UnknownEdgeKind(raw_kind.to_owned()).into());
        }
        let src = resolve_ref(builder, &principal, options)?;
        let mut flags = EdgeFlags::default();
        flags.set(
            EdgeFlags::INHERITED,
            ace_map
                .get("IsInherited")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
        let mut props = edge_props(builder, source_file, raw_kind)?;
        let inherited_key = builder.intern("inherited")?;
        props.insert(
            inherited_key,
            PropertyValue::Bool(flags.contains(EdgeFlags::INHERITED)),
        );
        builder
            .add_edge(src, current, kind, flags, props)
            .map_err(anyhow::Error::from)?;
    }
    Ok(())
}

fn ingest_containment(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    if let Some(parent) = map
        .get("ContainedBy")
        .and_then(|value| ref_from_value(value, NodeKind::Unknown))
    {
        add_ref_to_edge(
            builder,
            &parent,
            current,
            EdgeKind::Contains,
            source_file,
            "ContainedBy",
            options,
        )?;
    }
    for child in map
        .get("ChildObjects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(child_ref) = ref_from_value(child, NodeKind::Unknown) {
            add_edge_to_ref(
                builder,
                current,
                &child_ref,
                EdgeKind::Contains,
                source_file,
                "ChildObjects",
                options,
            )?;
        }
    }
    for link in map
        .get("Links")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(gpo) = ref_from_value(link, NodeKind::GPO) else {
            continue;
        };
        add_edge_to_ref(
            builder,
            current,
            &gpo,
            EdgeKind::GpLink,
            source_file,
            "Links",
            options,
        )?;
    }
    Ok(())
}

fn ingest_delegation(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    for item in map
        .get("AllowedToDelegate")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(target) = ref_from_value(item, NodeKind::Computer) {
            add_edge_to_ref(
                builder,
                current,
                &target,
                EdgeKind::AllowedToDelegate,
                source_file,
                "AllowedToDelegate",
                options,
            )?;
        }
    }
    for item in map
        .get("AllowedToAct")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(principal) = ref_from_value(item, NodeKind::Unknown) {
            add_ref_to_edge(
                builder,
                &principal,
                current,
                EdgeKind::AllowedToAct,
                source_file,
                "AllowedToAct",
                options,
            )?;
        }
    }
    Ok(())
}

fn result_refs(value: Option<&Value>, fallback_kind: NodeKind) -> Vec<RefObject> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| ref_from_value(item, fallback_kind))
            .collect(),
        Some(Value::Object(map)) => map
            .get("Results")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| ref_from_value(item, fallback_kind))
            .collect(),
        _ => Vec::new(),
    }
}

fn ingest_sessions(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    for field in ["Sessions", "PrivilegedSessions", "RegistrySessions"] {
        for user_ref in result_refs(map.get(field), NodeKind::User) {
            add_edge_to_ref(
                builder,
                current,
                &user_ref,
                EdgeKind::HasSession,
                source_file,
                field,
                options,
            )?;
        }
    }
    Ok(())
}

fn ingest_v5_computer_privileges(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    for (field, kind) in [
        ("LocalAdmins", EdgeKind::AdminTo),
        ("RemoteDesktopUsers", EdgeKind::CanRDP),
        ("DcomUsers", EdgeKind::ExecuteDCOM),
        ("PSRemoteUsers", EdgeKind::CanPSRemote),
    ] {
        for principal in result_refs(map.get(field), NodeKind::Unknown) {
            add_ref_to_edge(
                builder,
                &principal,
                current,
                kind,
                source_file,
                field,
                options,
            )?;
        }
    }
    Ok(())
}

fn ingest_gpo_changes(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    _current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    let Some(changes) = map.get("GPOChanges").and_then(Value::as_object) else {
        return Ok(());
    };
    let affected = result_refs(changes.get("AffectedComputers"), NodeKind::Computer);
    if affected.is_empty() {
        return Ok(());
    }
    for (field, kind) in [
        ("LocalAdmins", EdgeKind::AdminTo),
        ("RemoteDesktopUsers", EdgeKind::CanRDP),
        ("DcomUsers", EdgeKind::ExecuteDCOM),
        ("PSRemoteUsers", EdgeKind::CanPSRemote),
    ] {
        let principals = result_refs(changes.get(field), NodeKind::Unknown);
        for principal in &principals {
            for computer in &affected {
                let src = resolve_ref(builder, principal, options)?;
                let dst = resolve_ref(builder, computer, options)?;
                let props = edge_props(builder, source_file, field)?;
                builder
                    .add_edge(src, dst, kind, EdgeFlags::default(), props)
                    .map_err(anyhow::Error::from)?;
            }
        }
    }
    Ok(())
}

fn ingest_local_groups(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    let Some(local_groups) = map.get("LocalGroups") else {
        return Ok(());
    };
    let results = match local_groups {
        Value::Object(map) => map.get("Results").and_then(Value::as_array),
        Value::Array(items) => Some(items),
        _ => None,
    };
    let Some(results) = results else {
        return Ok(());
    };
    for group in results {
        let Some(group_map) = group.as_object() else {
            continue;
        };
        let Some(group_ref) = object_reference(group_map, NodeKind::Group) else {
            continue;
        };
        let members = group_map
            .get("Results")
            .or_else(|| group_map.get("Members"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        if members.is_empty() {
            continue;
        }
        let group_id = resolve_ref(builder, &group_ref, options)?;
        let props = edge_props(builder, source_file, "LocalGroups")?;
        builder
            .add_edge(
                group_id,
                current,
                EdgeKind::LocalToComputer,
                EdgeFlags::default(),
                props,
            )
            .map_err(anyhow::Error::from)?;
        let direct_kind = local_group_direct_edge_kind(&group_ref);
        for member in members {
            if let Some(member_ref) = ref_from_value(member, NodeKind::Unknown) {
                add_ref_to_edge(
                    builder,
                    &member_ref,
                    group_id,
                    EdgeKind::MemberOfLocalGroup,
                    source_file,
                    "LocalGroups",
                    options,
                )?;
                let Some(kind) = direct_kind else {
                    continue;
                };
                add_ref_to_edge(
                    builder,
                    &member_ref,
                    current,
                    kind,
                    source_file,
                    "LocalGroups",
                    options,
                )?;
            }
        }
    }
    Ok(())
}

fn local_group_direct_edge_kind(group_ref: &RefObject) -> Option<EdgeKind> {
    let id = group_ref.object_id.to_ascii_uppercase();
    if id.ends_with("-544") {
        Some(EdgeKind::AdminTo)
    } else if id.ends_with("-555") {
        Some(EdgeKind::CanRDP)
    } else if id.ends_with("-562") {
        Some(EdgeKind::ExecuteDCOM)
    } else if id.ends_with("-580") {
        Some(EdgeKind::CanPSRemote)
    } else {
        None
    }
}

fn ingest_user_rights(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    let Some(user_rights) = map.get("UserRights") else {
        return Ok(());
    };
    let results = match user_rights {
        Value::Object(map) => map.get("Results").and_then(Value::as_array),
        Value::Array(items) => Some(items),
        _ => None,
    };
    let Some(results) = results else {
        return Ok(());
    };
    for right in results {
        let Some(right_map) = right.as_object() else {
            continue;
        };
        let right_name = string_field(right_map, "Privilege")
            .or_else(|| string_field(right_map, "RightName"))
            .unwrap_or("UserRights");
        let kind = if right_name.eq_ignore_ascii_case("SeRemoteInteractiveLogonRight") {
            EdgeKind::CanRDP
        } else {
            EdgeKind::AdminTo
        };
        for member in right_map
            .get("Results")
            .or_else(|| right_map.get("Members"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(member_ref) = ref_from_value(member, NodeKind::Unknown) {
                add_ref_to_edge(
                    builder,
                    &member_ref,
                    current,
                    kind,
                    source_file,
                    right_name,
                    options,
                )?;
            }
        }
    }
    Ok(())
}

fn ingest_special_identity_claims(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    current_ref: &RefObject,
    source_file: &str,
) -> Result<()> {
    let props = properties(map);
    let name = string_prop(props, "name").unwrap_or_default();
    let is_everyone = name
        .split('@')
        .next()
        .unwrap_or(name)
        .eq_ignore_ascii_case("EVERYONE")
        || current_ref
            .object_id
            .to_ascii_uppercase()
            .ends_with("-S-1-1-0");
    if !is_everyone {
        return Ok(());
    }

    let Some(prefix) = current_ref.object_id.strip_suffix("-S-1-1-0") else {
        return Ok(());
    };
    let mut target_ids = [
        "S-1-5-2",
        "S-1-5-15",
        "S-1-5-65-1",
        "S-1-18-1",
        "S-1-18-4",
        "S-1-18-5",
        "S-1-5-64-10",
        "S-1-5-64-14",
        "S-1-5-64-21",
    ]
    .iter()
    .map(|sid| format!("{prefix}-{sid}"))
    .collect::<Vec<_>>();
    if let Some(domain_sid) = string_prop(props, "domainsid") {
        target_ids.push(format!("{domain_sid}-501"));
    }

    for target_id in target_ids {
        let Some(target) = builder.get_node_by_identity(&target_id) else {
            continue;
        };
        let props = edge_props(builder, source_file, "ClaimSpecialIdentity")?;
        builder
            .add_edge(
                current,
                target,
                EdgeKind::ClaimSpecialIdentity,
                EdgeFlags::default(),
                props,
            )
            .map_err(anyhow::Error::from)?;
    }
    Ok(())
}

fn ingest_trusts(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    for trust in map
        .get("Trusts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(trust_map) = trust.as_object() else {
            continue;
        };
        let target_sid = string_field(trust_map, "TargetDomainSid");
        let target_name = string_field(trust_map, "TargetDomainName");
        let object_id = target_sid.or(target_name);
        let Some(object_id) = object_id else {
            continue;
        };
        let cross_forest = string_field(trust_map, "TrustType")
            .is_some_and(|value| value.to_ascii_lowercase().contains("forest"))
            || trust_map
                .get("TrustType")
                .and_then(Value::as_u64)
                .is_some_and(|value| value == 2);
        let kind = if cross_forest {
            EdgeKind::CrossForestTrust
        } else {
            EdgeKind::SameForestTrust
        };
        let target = if let Some(target) = builder
            .get_node_by_identity(object_id)
            .or_else(|| target_name.and_then(|name| builder.get_node_by_identity(name)))
        {
            target
        } else {
            if options.strict && !options.allow_unknown {
                bail!("unresolved trust target in strict mode: {object_id}");
            }
            let mut draft = NodeDraft::new(NodeKind::Domain, target_name.unwrap_or(object_id));
            draft.object_id = Some(object_id.to_owned());
            draft.sid = target_sid.map(str::to_owned);
            let placeholder_key = builder.intern("placeholder")?;
            draft
                .props
                .insert(placeholder_key, PropertyValue::Bool(true));
            builder.add_or_get_node(draft)?
        };
        let mut props = edge_props(builder, source_file, "Trusts")?;
        for (key, value) in trust_map {
            if let Some(value) = json_value_to_property(builder, value)? {
                props.insert(builder.intern(key)?, value);
            }
        }
        builder
            .add_edge(current, target, kind, EdgeFlags::default(), props)
            .map_err(anyhow::Error::from)?;
    }
    Ok(())
}

fn ingest_misc_relationships(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    for item in map
        .get("HasSIDHistory")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(target) = ref_from_value(item, NodeKind::Unknown) {
            add_edge_to_ref(
                builder,
                current,
                &target,
                EdgeKind::HasSIDHistory,
                source_file,
                "HasSIDHistory",
                options,
            )?;
        }
    }
    for item in map
        .get("DumpSMSAPassword")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(principal) = ref_from_value(item, NodeKind::Unknown) {
            add_ref_to_edge(
                builder,
                &principal,
                current,
                EdgeKind::DumpSMSAPassword,
                source_file,
                "DumpSMSAPassword",
                options,
            )?;
        }
    }
    for item in map
        .get("SPNTargets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(target) = ref_from_value(item, NodeKind::Computer) {
            add_edge_to_ref(
                builder,
                current,
                &target,
                EdgeKind::Unknown,
                source_file,
                "SPNTargets",
                options,
            )?;
        }
    }
    Ok(())
}

fn ingest_azure_relationships(
    builder: &mut GraphBuilder,
    map: &Map<String, Value>,
    current: NodeId,
    current_kind: NodeKind,
    source_file: &str,
    options: &IngestOptions,
) -> Result<()> {
    let azure_context = is_azure_node_kind(current_kind);
    if !azure_context && !has_explicit_azure_relationship_fields(map) {
        return Ok(());
    }

    let member_of_fields: &[&str] = if azure_context {
        &["MemberOf", "AzureMemberOf", "AZMemberOf"]
    } else {
        &["AzureMemberOf", "AZMemberOf"]
    };
    for field in member_of_fields {
        let field = *field;
        for target in result_refs(map.get(field), NodeKind::AzureGroup) {
            add_edge_to_ref(
                builder,
                current,
                &target,
                EdgeKind::AzureMemberOf,
                source_file,
                field,
                options,
            )?;
        }
    }
    let members_fields: &[&str] = if azure_context {
        &["Members", "AzureMembers", "AZMembers"]
    } else {
        &["AzureMembers", "AZMembers"]
    };
    for field in members_fields {
        let field = *field;
        for member in result_refs(map.get(field), NodeKind::Unknown) {
            add_ref_to_edge(
                builder,
                &member,
                current,
                EdgeKind::AzureMemberOf,
                source_file,
                field,
                options,
            )?;
        }
    }
    let owner_fields: &[&str] = if azure_context {
        &["Owners", "AzureOwners", "AZOwners"]
    } else {
        &["AzureOwners", "AZOwners"]
    };
    for field in owner_fields {
        let field = *field;
        for owner in result_refs(map.get(field), NodeKind::Unknown) {
            add_ref_to_edge(
                builder,
                &owner,
                current,
                EdgeKind::AzureOwner,
                source_file,
                field,
                options,
            )?;
        }
    }
    let owned_object_fields: &[&str] = if azure_context {
        &["OwnedObjects", "AzureOwnedObjects", "AZOwnedObjects"]
    } else {
        &["AzureOwnedObjects", "AZOwnedObjects"]
    };
    for field in owned_object_fields {
        let field = *field;
        for owned in result_refs(map.get(field), NodeKind::Unknown) {
            add_edge_to_ref(
                builder,
                current,
                &owned,
                EdgeKind::AzureOwner,
                source_file,
                field,
                options,
            )?;
        }
    }
    let role_fields: &[&str] = if azure_context {
        &[
            "AppRoleAssignments",
            "RoleAssignments",
            "AzureRoleAssignments",
            "AZRoleAssignments",
        ]
    } else {
        &["AzureRoleAssignments", "AZRoleAssignments"]
    };
    for field in role_fields {
        let field = *field;
        for role in result_refs(map.get(field), NodeKind::AzureRole) {
            add_edge_to_ref(
                builder,
                current,
                &role,
                EdgeKind::AzureContributor,
                source_file,
                field,
                options,
            )?;
        }
    }
    let admin_fields: &[&str] = if azure_context {
        &[
            "AdminRoles",
            "AzureAdmins",
            "AZAdmins",
            "GlobalAdmins",
            "PrivilegedRoleAdmins",
        ]
    } else {
        &["AzureAdmins", "AZAdmins"]
    };
    for field in admin_fields {
        let field = *field;
        for admin in result_refs(map.get(field), NodeKind::Unknown) {
            add_ref_to_edge(
                builder,
                &admin,
                current,
                EdgeKind::AzureAdmin,
                source_file,
                field,
                options,
            )?;
        }
    }
    let add_member_fields: &[&str] = if azure_context {
        &["AddMembers", "AzureAddMembers", "AZAddMembers"]
    } else {
        &["AzureAddMembers", "AZAddMembers"]
    };
    for field in add_member_fields {
        let field = *field;
        for principal in result_refs(map.get(field), NodeKind::Unknown) {
            add_ref_to_edge(
                builder,
                &principal,
                current,
                EdgeKind::AzureAddMembers,
                source_file,
                field,
                options,
            )?;
        }
    }
    Ok(())
}

fn is_azure_node_kind(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::AzureUser
            | NodeKind::AzureGroup
            | NodeKind::AzureApp
            | NodeKind::AzureServicePrincipal
            | NodeKind::AzureRole
            | NodeKind::AzureTenant
    )
}

fn has_explicit_azure_relationship_fields(map: &Map<String, Value>) -> bool {
    [
        "AzureMemberOf",
        "AZMemberOf",
        "AzureMembers",
        "AZMembers",
        "AzureOwners",
        "AZOwners",
        "AzureOwnedObjects",
        "AZOwnedObjects",
        "AzureRoleAssignments",
        "AZRoleAssignments",
        "AzureAdmins",
        "AZAdmins",
        "AzureAddMembers",
        "AZAddMembers",
    ]
    .iter()
    .any(|field| map.contains_key(*field))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(name: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("abh-ingest-{name}-{}-{unique}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn infers_collection_type_from_file() {
        assert_eq!(
            infer_collection_type("20240530133544_users.json").as_deref(),
            Some("users")
        );
    }

    #[test]
    fn parses_utf8_bom_json() {
        let value = parse_json_bytes(
            b"\xEF\xBB\xBF{\"data\":[],\"meta\":{\"type\":\"users\",\"version\":5}}",
        )
        .unwrap();
        assert_eq!(value["meta"]["version"].as_u64(), Some(5));
    }

    #[test]
    fn directory_ingest_combines_sorted_json_files_and_ignores_other_entries() {
        let directory = TestDirectory::new("directory-input");
        fs::write(
            directory.0.join("01_nodes.json"),
            serde_json::to_vec(&json!({
                "nodes": [
                    {"id": "user-1", "kind": "User", "name": "ALICE@CORP.LOCAL"}
                ],
                "edges": []
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            directory.0.join("02_relationships.JsOn"),
            serde_json::to_vec(&json!({
                "nodes": [
                    {"id": "group-1", "kind": "Group", "name": "ADMINS@CORP.LOCAL"}
                ],
                "edges": [
                    {"source": "user-1", "target": "group-1", "kind": "MemberOf"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(directory.0.join("ignored.ndjson"), b"not json").unwrap();
        fs::write(directory.0.join("ignored.zip"), b"not a zip").unwrap();
        fs::write(directory.0.join("ignored.txt"), b"not json").unwrap();
        let nested = directory.0.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::write(nested.join("ignored_users.json"), b"not json").unwrap();

        let collections = read_collections(&directory.0, &IngestOptions::default()).unwrap();
        assert_eq!(
            collections
                .iter()
                .map(|collection| collection.source_file.as_str())
                .collect::<Vec<_>>(),
            vec![
                "01_nodes.json",
                "01_nodes.json",
                "02_relationships.JsOn",
                "02_relationships.JsOn"
            ]
        );

        let graph = ingest_path(&directory.0, &IngestOptions::default()).unwrap();
        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].kind, EdgeKind::MemberOf);
        assert!(graph.resolve_node("ALICE@CORP.LOCAL").is_some());
        assert!(graph.resolve_node("ADMINS@CORP.LOCAL").is_some());
    }

    #[test]
    fn directory_ingest_rejects_directories_without_json_files() {
        let directory = TestDirectory::new("empty-directory");
        fs::write(directory.0.join("ignored.txt"), b"not json").unwrap();

        let error = ingest_path(&directory.0, &IngestOptions::default()).unwrap_err();
        assert!(error
            .to_string()
            .contains("no supported BloodHound JSON collections found"));
        let directory_name = directory.0.display().to_string();
        assert!(error.to_string().contains(directory_name.as_str()));
    }

    #[test]
    fn directory_ingest_reports_malformed_and_unsupported_json_paths() {
        for (name, contents) in [
            ("malformed.json", "{not-json"),
            ("unsupported.json", "{\"unrelated\":true}"),
        ] {
            let directory = TestDirectory::new("bad-json");
            let input = directory.0.join(name);
            fs::write(&input, contents).unwrap();

            let error = ingest_path(
                &directory.0,
                &IngestOptions {
                    strict: false,
                    ..IngestOptions::default()
                },
            )
            .unwrap_err();
            let message = format!("{error:#}");
            let input_name = input.display().to_string();
            assert!(message.contains(input_name.as_str()), "{message}");
        }
    }

    #[test]
    fn maps_node_flags_from_props() {
        let mut props = Map::new();
        props.insert("Enabled".to_owned(), Value::Bool(true));
        props.insert("OWNED".to_owned(), Value::String("yes".to_owned()));
        props.insert("Has-SPN".to_owned(), Value::Number(1.into()));
        let flags = node_flags(NodeKind::User, "alice", &props, &Map::new());
        assert!(flags.contains(NodeFlags::ENABLED));
        assert!(flags.contains(NodeFlags::OWNED));
        assert!(flags.contains(NodeFlags::KERBEROASTABLE));
    }

    #[test]
    fn ingests_opengraph_nodes_and_edges() {
        let collections = collections_from_value(
            "opengraph.json",
            json!({
                "nodes": [
                    {
                        "id": "user-1",
                        "kind": "User",
                        "name": "ALICE@CORP.LOCAL",
                        "properties": {"enabled": true}
                    },
                    {
                        "id": "group-1",
                        "kind": "Group",
                        "name": "DOMAIN ADMINS@CORP.LOCAL"
                    }
                ],
                "edges": [
                    {"source": "user-1", "target": "group-1", "kind": "MemberOf"}
                ]
            }),
        )
        .unwrap();
        assert_eq!(collections.len(), 2);
        assert_eq!(collections[0].collection_type, "opengraph_nodes");
        assert_eq!(collections[1].collection_type, "opengraph_edges");

        let options = IngestOptions::default();
        let mut builder = GraphBuilder::new();
        for collection in &collections {
            ingest_nodes(collection, &mut builder, &options).unwrap();
        }
        for collection in &collections {
            ingest_edges(collection, &mut builder, &options).unwrap();
        }
        let graph = builder.finish().unwrap();

        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.nodes[0].kind, NodeKind::User);
        assert_eq!(graph.nodes[1].kind, NodeKind::Group);
        assert_eq!(graph.edges[0].kind, EdgeKind::MemberOf);
        assert!(graph.resolve_node("user-1").is_some());
        assert!(graph.resolve_node("ALICE@CORP.LOCAL").is_some());
    }

    #[test]
    fn ad_memberof_does_not_create_azure_memberof() {
        let collection = RawCollection {
            source_file: "users.json".to_owned(),
            collection_type: "users".to_owned(),
            version: Some(6),
            data: vec![json!({
                "ObjectIdentifier": "S-1-5-21-1-500",
                "Properties": {"name": "ADMINISTRATOR@CORP.LOCAL", "enabled": true},
                "MemberOf": [
                    {"ObjectIdentifier": "S-1-5-21-1-512", "ObjectType": "Group"}
                ]
            })],
        };
        let options = IngestOptions::default();
        let mut builder = GraphBuilder::new();
        ingest_nodes(&collection, &mut builder, &options).unwrap();
        ingest_edges(&collection, &mut builder, &options).unwrap();
        let graph = builder.finish().unwrap();

        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].kind, EdgeKind::MemberOf);
        assert!(graph
            .edges
            .iter()
            .all(|edge| edge.kind != EdgeKind::AzureMemberOf));
    }

    #[test]
    fn overlapping_same_domain_collections_do_not_duplicate_records() {
        let user = json!({
            "ObjectIdentifier": "S-1-5-21-1-1101",
            "Properties": {"name": "ALICE@CORP.LOCAL", "enabled": true},
            "MemberOf": [
                {"ObjectIdentifier": "S-1-5-21-1-512", "ObjectType": "Group"}
            ]
        });
        let collections = [
            RawCollection {
                source_file: "collector-a_users.json".to_owned(),
                collection_type: "users".to_owned(),
                version: Some(6),
                data: vec![user.clone()],
            },
            RawCollection {
                source_file: "collector-b_users.json".to_owned(),
                collection_type: "users".to_owned(),
                version: Some(6),
                data: vec![user],
            },
        ];
        let options = IngestOptions::default();
        let mut builder = GraphBuilder::new();
        for collection in &collections {
            ingest_nodes(collection, &mut builder, &options).unwrap();
        }
        for collection in &collections {
            ingest_edges(collection, &mut builder, &options).unwrap();
        }
        let graph = builder.finish().unwrap();

        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].kind, EdgeKind::MemberOf);
        assert_eq!(
            graph
                .edge_property(graph.edges[0].id, "source")
                .and_then(|value| match value {
                    PropertyValue::String(id) => Some(graph.str(*id)),
                    _ => None,
                }),
            Some("collector-b_users.json")
        );
    }

    #[test]
    fn azure_memberof_requires_azure_collection_context() {
        let collection = RawCollection {
            source_file: "azusers.json".to_owned(),
            collection_type: "azusers".to_owned(),
            version: None,
            data: vec![json!({
                "ObjectIdentifier": "az-user-1",
                "Properties": {"name": "azure-user"},
                "MemberOf": [
                    {"ObjectIdentifier": "az-group-1", "ObjectType": "AZGroup"}
                ]
            })],
        };
        let options = IngestOptions::default();
        let mut builder = GraphBuilder::new();
        ingest_nodes(&collection, &mut builder, &options).unwrap();
        ingest_edges(&collection, &mut builder, &options).unwrap();
        let graph = builder.finish().unwrap();

        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].kind, EdgeKind::AzureMemberOf);
        assert!(graph
            .edges
            .iter()
            .all(|edge| edge.kind != EdgeKind::MemberOf));
    }

    #[test]
    fn ingests_session_results_with_user_sid() {
        let computer_collection = RawCollection {
            source_file: "computers.json".to_owned(),
            collection_type: "computers".to_owned(),
            version: Some(5),
            data: vec![json!({
                "ObjectIdentifier": "S-1-5-21-1-1002",
                "Properties": {"name": "DC01.CORP.LOCAL"},
                "RegistrySessions": {
                    "Collected": true,
                    "Results": [
                        {
                            "UserSID": "S-1-5-21-1-1608",
                            "ComputerSID": "S-1-5-21-1-1002"
                        }
                    ]
                }
            })],
        };
        let user_collection = RawCollection {
            source_file: "users.json".to_owned(),
            collection_type: "users".to_owned(),
            version: Some(5),
            data: vec![json!({
                "ObjectIdentifier": "S-1-5-21-1-1608",
                "Properties": {"name": "JULIO@CORP.LOCAL", "enabled": true}
            })],
        };
        let options = IngestOptions::default();
        let mut builder = GraphBuilder::new();
        for collection in [&computer_collection, &user_collection] {
            ingest_nodes(collection, &mut builder, &options).unwrap();
        }
        ingest_edges(&computer_collection, &mut builder, &options).unwrap();
        let graph = builder.finish().unwrap();

        assert_eq!(graph.edges.len(), 1);
        let edge = &graph.edges[0];
        assert_eq!(edge.kind, EdgeKind::HasSession);
        assert_eq!(graph.node_name(edge.src), "DC01.CORP.LOCAL");
        assert_eq!(graph.node_name(edge.dst), "JULIO@CORP.LOCAL");
    }

    #[test]
    fn ingests_numeric_cross_forest_trust_security_properties() {
        let collection = RawCollection {
            source_file: "domains.json".to_owned(),
            collection_type: "domains".to_owned(),
            version: Some(6),
            data: vec![json!({
                "ObjectIdentifier": "S-1-5-21-1",
                "Properties": {"name": "CORP.LOCAL"},
                "Trusts": [{
                    "TargetDomainSid": "S-1-5-21-2",
                    "TargetDomainName": "PARTNER.LOCAL",
                    "TrustType": 2,
                    "SidFilteringEnabled": false,
                    "TGTDelegationEnabled": true
                }]
            })],
        };
        let options = IngestOptions::default();
        let mut builder = GraphBuilder::new();
        ingest_nodes(&collection, &mut builder, &options).unwrap();
        ingest_edges(&collection, &mut builder, &options).unwrap();
        let graph = builder.finish().unwrap();

        let edge = &graph.edges[0];
        assert_eq!(edge.kind, EdgeKind::CrossForestTrust);
        assert_eq!(graph.node_name(edge.dst), "PARTNER.LOCAL");
        assert_eq!(
            graph.edge_property(edge.id, "SidFilteringEnabled"),
            Some(&PropertyValue::Bool(false))
        );
        assert_eq!(
            graph.edge_property(edge.id, "TGTDelegationEnabled"),
            Some(&PropertyValue::Bool(true))
        );
    }
}
