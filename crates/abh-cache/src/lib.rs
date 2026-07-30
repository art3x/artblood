use abh_graph::{CsrAdjacency, Graph};
use abh_schema::{
    EdgeFlags, EdgeKind, EdgeRecord, NodeFlags, NodeId, NodeKind, NodeRecord, PropertyValue,
    StringId, NONE_STRING,
};
use anyhow::{bail, ensure, Context, Result};
use chrono::{SecondsFormat, Utc};
use memmap2::{Mmap, MmapOptions};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::Path;

const FORMAT: &str = "abh-cache";
const FORMAT_VERSION: u32 = 1;
const STRINGS_MAGIC: &[u8; 8] = b"ABHSTR1\0";
const NODES_MAGIC: &[u8; 8] = b"ABHNOD1\0";
const EDGES_MAGIC: &[u8; 8] = b"ABHEDG1\0";
const PROPS_MAGIC: &[u8; 8] = b"ABHPRP1\0";
const ADJ_MAGIC: &[u8; 8] = b"ABHADJ1\0";
const OWNED_FILE: &str = "owned.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OwnedNodes {
    format_version: u32,
    node_ids: Vec<NodeId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheManifest {
    pub format: String,
    pub format_version: u32,
    pub created_by: String,
    pub created_at: String,
    pub source_files: Vec<String>,
    pub schema_sources: Vec<String>,
    pub node_count: u64,
    pub edge_count: u64,
    pub string_count: u64,
    pub property_count: u64,
    pub endianness: String,
    pub compression: String,
    pub checksum: CacheChecksum,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheChecksum {
    pub algorithm: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct WriteOptions {
    pub force: bool,
    pub source_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub manifest: Option<CacheManifest>,
    pub checks: Vec<DoctorCheck>,
}

pub fn write_cache(path: impl AsRef<Path>, graph: &Graph, options: &WriteOptions) -> Result<()> {
    let path = path.as_ref();
    prepare_cache_dir(path, options.force)?;

    write_strings(&path.join("strings.bin"), graph.strings.strings())?;
    write_nodes(&path.join("nodes.bin"), &graph.nodes)?;
    write_edges(&path.join("edges.bin"), &graph.edges)?;
    write_props(
        &path.join("props.bin"),
        &graph.node_props,
        &graph.edge_props,
    )?;
    write_adjacency(&path.join("adj_out.bin"), &graph.csr_out)?;
    write_adjacency(&path.join("adj_in.bin"), &graph.csr_in)?;
    write_indexes(&path.join("indexes.bin"), graph)?;
    write_owned_nodes(path, graph.bitmap("owned").iter())?;

    let checksum = checksum_cache_sections(path)?;
    let manifest = CacheManifest {
        format: FORMAT.to_owned(),
        format_version: FORMAT_VERSION,
        created_by: "abh".to_owned(),
        created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        source_files: options.source_files.clone(),
        schema_sources: vec!["SharpHound".to_owned()],
        node_count: graph.nodes.len() as u64,
        edge_count: graph.edges.len() as u64,
        string_count: graph.strings.strings().len() as u64,
        property_count: graph.node_props.iter().map(BTreeMap::len).sum::<usize>() as u64
            + graph.edge_props.iter().map(BTreeMap::len).sum::<usize>() as u64,
        endianness: "little".to_owned(),
        compression: "none".to_owned(),
        checksum: CacheChecksum {
            algorithm: "blake3".to_owned(),
            value: checksum,
        },
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    write_private_file(&path.join("manifest.json"), &manifest_bytes)?;
    Ok(())
}

pub fn read_cache(path: impl AsRef<Path>) -> Result<Graph> {
    let path = path.as_ref();
    ensure!(
        path.is_dir(),
        "packed cache files are not implemented yet: {}",
        path.display()
    );
    let manifest = read_manifest(path)?;
    validate_manifest(&manifest)?;
    let strings = read_strings(&path.join("strings.bin"), manifest.string_count as usize)?;
    let nodes = read_nodes(&path.join("nodes.bin"), manifest.node_count as usize)?;
    let edges = read_edges(&path.join("edges.bin"), manifest.edge_count as usize)?;
    let (node_props, edge_props) = read_props(
        &path.join("props.bin"),
        manifest.node_count as usize,
        manifest.edge_count as usize,
    )?;
    let mut graph = Graph::from_parts(strings, nodes, edges, node_props, edge_props)
        .map_err(anyhow::Error::from)?;
    if let Some(owned) = read_owned_nodes(path, graph.nodes.len())? {
        for node in &mut graph.nodes {
            node.flags.set(NodeFlags::OWNED, owned.contains(&node.id));
        }
        graph.rebuild_indexes()?;
    }
    Ok(graph)
}

/// Persists the authoritative owned-node set as a small mutable cache section.
///
/// The main graph sections remain immutable, so toggling ownership in the UI does not require
/// rewriting the complete cache.
pub fn write_owned_nodes(
    path: impl AsRef<Path>,
    node_ids: impl IntoIterator<Item = NodeId>,
) -> Result<()> {
    let path = path.as_ref().join(OWNED_FILE);
    let mut node_ids = node_ids.into_iter().collect::<Vec<_>>();
    node_ids.sort_unstable();
    node_ids.dedup();
    let data = serde_json::to_vec_pretty(&OwnedNodes {
        format_version: 1,
        node_ids,
    })?;
    write_private_file(&path, &data)
}

fn read_owned_nodes(
    path: &Path,
    node_count: usize,
) -> Result<Option<std::collections::BTreeSet<NodeId>>> {
    let path = path.join(OWNED_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let owned: OwnedNodes = serde_json::from_slice(
        &fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
    )?;
    ensure!(
        owned.format_version == 1,
        "unsupported owned-node format version: {}",
        owned.format_version
    );
    ensure!(
        owned.node_ids.iter().all(|id| (*id as usize) < node_count),
        "owned-node cache contains an out-of-range node id"
    );
    Ok(Some(owned.node_ids.into_iter().collect()))
}

pub fn read_manifest(path: impl AsRef<Path>) -> Result<CacheManifest> {
    let path = path.as_ref().join("manifest.json");
    let manifest = serde_json::from_slice(
        &fs::read(&path).with_context(|| format!("reading cache manifest {}", path.display()))?,
    )?;
    Ok(manifest)
}

pub fn doctor_cache(path: impl AsRef<Path>) -> DoctorReport {
    let path = path.as_ref();
    let mut checks = Vec::new();
    let mut manifest = None;

    macro_rules! check {
        ($name:expr, $ok:expr, $detail:expr) => {
            checks.push(DoctorCheck {
                name: $name.to_owned(),
                ok: $ok,
                detail: $detail.to_owned(),
            });
        };
    }

    check!("cache_path", path.exists(), &format!("{}", path.display()));
    if !path.exists() {
        return DoctorReport {
            ok: false,
            manifest,
            checks,
        };
    }
    check!("cache_directory", path.is_dir(), "directory cache expected");
    for file in [
        "manifest.json",
        "strings.bin",
        "nodes.bin",
        "edges.bin",
        "props.bin",
        "adj_out.bin",
        "adj_in.bin",
        "indexes.bin",
    ] {
        check!(file, path.join(file).exists(), "required cache section");
    }

    match read_manifest(path) {
        Ok(value) => {
            check!("manifest_parse", true, "manifest is valid JSON");
            check!(
                "manifest_format",
                value.format == FORMAT && value.format_version == FORMAT_VERSION,
                "format and version are supported"
            );
            manifest = Some(value);
        }
        Err(error) => {
            check!("manifest_parse", false, &error.to_string());
        }
    }

    match read_cache(path) {
        Ok(graph) => {
            check!("cache_load", true, "cache sections loaded");
            let dangling = graph
                .edges
                .iter()
                .filter(|edge| graph.node(edge.src).is_none() || graph.node(edge.dst).is_none())
                .count();
            check!(
                "dangling_edges",
                dangling == 0,
                &format!("{dangling} dangling edges")
            );
            check!(
                "adjacency",
                graph.csr_out.edge_ids.len() == graph.edges.len()
                    && graph.csr_in.edge_ids.len() == graph.edges.len(),
                "CSR adjacency size matches edge count"
            );
        }
        Err(error) => {
            check!("cache_load", false, &error.to_string());
        }
    }

    let ok = checks.iter().all(|check| check.ok);
    DoctorReport {
        ok,
        manifest,
        checks,
    }
}

fn prepare_cache_dir(path: &Path, force: bool) -> Result<()> {
    if path.exists() {
        if !force {
            bail!(
                "cache path already exists: {} (use --force to overwrite)",
                path.display()
            );
        }
        if path.is_dir() {
            fs::remove_dir_all(path)
                .with_context(|| format!("removing existing cache {}", path.display()))?;
        } else {
            fs::remove_file(path)
                .with_context(|| format!("removing existing cache file {}", path.display()))?;
        }
    }
    fs::create_dir_all(path).with_context(|| format!("creating cache dir {}", path.display()))?;
    restrict_directory_permissions(path)?;
    Ok(())
}

fn create_private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    restrict_file_permissions(path)?;
    Ok(file)
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file = create_private_file(path)?;
    file.write_all(contents)
        .with_context(|| format!("writing {}", path.display()))?;
    file.flush()
        .with_context(|| format!("flushing {}", path.display()))
}

fn restrict_directory_permissions(_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(_path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting permissions on {}", _path.display()))?;
    }
    Ok(())
}

fn restrict_file_permissions(_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(_path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting permissions on {}", _path.display()))?;
    }
    Ok(())
}

fn validate_manifest(manifest: &CacheManifest) -> Result<()> {
    ensure!(
        manifest.format == FORMAT,
        "unsupported cache format: {}",
        manifest.format
    );
    ensure!(
        manifest.format_version == FORMAT_VERSION,
        "unsupported cache format version: {}",
        manifest.format_version
    );
    ensure!(
        manifest.endianness == "little",
        "unsupported cache endianness: {}",
        manifest.endianness
    );
    ensure!(
        manifest.compression == "none",
        "unsupported cache compression: {}",
        manifest.compression
    );
    Ok(())
}

fn write_strings(path: &Path, strings: &[String]) -> Result<()> {
    let mut file = BufWriter::new(create_private_file(path)?);
    file.write_all(STRINGS_MAGIC)?;
    write_u32(&mut file, strings.len() as u32)?;
    for value in strings {
        write_u32(&mut file, value.len() as u32)?;
        file.write_all(value.as_bytes())?;
    }
    Ok(())
}

fn read_strings(path: &Path, expected_count: usize) -> Result<Vec<String>> {
    let mmap = mmap_read(path)?;
    let mut cursor = Cursor::new(&mmap);
    cursor.expect_magic(STRINGS_MAGIC)?;
    let count = cursor.u32()? as usize;
    ensure!(count == expected_count, "string count mismatch");
    let mut strings = Vec::with_capacity(count);
    for _ in 0..count {
        let len = cursor.u32()? as usize;
        let bytes = cursor.bytes(len)?;
        strings.push(String::from_utf8(bytes.to_vec())?);
    }
    Ok(strings)
}

fn write_nodes(path: &Path, nodes: &[NodeRecord]) -> Result<()> {
    let mut file = BufWriter::new(create_private_file(path)?);
    file.write_all(NODES_MAGIC)?;
    write_u32(&mut file, nodes.len() as u32)?;
    for node in nodes {
        write_u32(&mut file, node.id)?;
        write_u16(&mut file, node.kind.to_u16())?;
        write_u32(&mut file, node.flags.0)?;
        write_u32(&mut file, node.primary_name)?;
        write_u32(&mut file, optional_string(node.object_id))?;
        write_u32(&mut file, optional_string(node.sid))?;
        write_u32(&mut file, optional_string(node.distinguished_name))?;
        write_u32(&mut file, node.first_prop_offset)?;
        write_u16(&mut file, node.prop_count)?;
        write_u16(&mut file, 0)?;
    }
    Ok(())
}

fn read_nodes(path: &Path, expected_count: usize) -> Result<Vec<NodeRecord>> {
    let mmap = mmap_read(path)?;
    let mut cursor = Cursor::new(&mmap);
    cursor.expect_magic(NODES_MAGIC)?;
    let count = cursor.u32()? as usize;
    ensure!(count == expected_count, "node count mismatch");
    let mut nodes = Vec::with_capacity(count);
    for _ in 0..count {
        let id = cursor.u32()?;
        let kind = NodeKind::from_u16(cursor.u16()?);
        let flags = NodeFlags(cursor.u32()?);
        let primary_name = cursor.u32()?;
        let object_id = raw_string(cursor.u32()?);
        let sid = raw_string(cursor.u32()?);
        let distinguished_name = raw_string(cursor.u32()?);
        let first_prop_offset = cursor.u32()?;
        let prop_count = cursor.u16()?;
        let _pad = cursor.u16()?;
        nodes.push(NodeRecord {
            id,
            kind,
            primary_name,
            object_id,
            sid,
            distinguished_name,
            flags,
            first_prop_offset,
            prop_count,
        });
    }
    Ok(nodes)
}

fn write_edges(path: &Path, edges: &[EdgeRecord]) -> Result<()> {
    let mut file = BufWriter::new(create_private_file(path)?);
    file.write_all(EDGES_MAGIC)?;
    write_u32(&mut file, edges.len() as u32)?;
    for edge in edges {
        write_u32(&mut file, edge.id)?;
        write_u32(&mut file, edge.src)?;
        write_u32(&mut file, edge.dst)?;
        write_u16(&mut file, edge.kind.to_u16())?;
        write_u32(&mut file, edge.flags.0)?;
        write_u32(&mut file, edge.first_prop_offset)?;
        write_u16(&mut file, edge.prop_count)?;
        write_u16(&mut file, 0)?;
    }
    Ok(())
}

fn read_edges(path: &Path, expected_count: usize) -> Result<Vec<EdgeRecord>> {
    let mmap = mmap_read(path)?;
    let mut cursor = Cursor::new(&mmap);
    cursor.expect_magic(EDGES_MAGIC)?;
    let count = cursor.u32()? as usize;
    ensure!(count == expected_count, "edge count mismatch");
    let mut edges = Vec::with_capacity(count);
    for _ in 0..count {
        let id = cursor.u32()?;
        let src = cursor.u32()?;
        let dst = cursor.u32()?;
        let kind = EdgeKind::from_u16(cursor.u16()?);
        let flags = EdgeFlags(cursor.u32()?);
        let first_prop_offset = cursor.u32()?;
        let prop_count = cursor.u16()?;
        let _pad = cursor.u16()?;
        edges.push(EdgeRecord {
            id,
            src,
            dst,
            kind,
            flags,
            first_prop_offset,
            prop_count,
        });
    }
    Ok(edges)
}

fn write_props(
    path: &Path,
    node_props: &[BTreeMap<StringId, PropertyValue>],
    edge_props: &[BTreeMap<StringId, PropertyValue>],
) -> Result<()> {
    let mut file = BufWriter::new(create_private_file(path)?);
    file.write_all(PROPS_MAGIC)?;
    write_u64(
        &mut file,
        node_props.iter().map(BTreeMap::len).sum::<usize>() as u64,
    )?;
    for (owner, props) in node_props.iter().enumerate() {
        for (key, value) in props {
            write_prop_record(&mut file, owner as u32, *key, *value)?;
        }
    }
    write_u64(
        &mut file,
        edge_props.iter().map(BTreeMap::len).sum::<usize>() as u64,
    )?;
    for (owner, props) in edge_props.iter().enumerate() {
        for (key, value) in props {
            write_prop_record(&mut file, owner as u32, *key, *value)?;
        }
    }
    Ok(())
}

type PropertyMaps = Vec<BTreeMap<StringId, PropertyValue>>;

fn read_props(
    path: &Path,
    node_count: usize,
    edge_count: usize,
) -> Result<(PropertyMaps, PropertyMaps)> {
    let mmap = mmap_read(path)?;
    let mut cursor = Cursor::new(&mmap);
    cursor.expect_magic(PROPS_MAGIC)?;
    let mut node_props = vec![BTreeMap::new(); node_count];
    let node_prop_count = cursor.u64()? as usize;
    for _ in 0..node_prop_count {
        let (owner, key, value) = read_prop_record(&mut cursor)?;
        if let Some(props) = node_props.get_mut(owner as usize) {
            props.insert(key, value);
        }
    }
    let mut edge_props = vec![BTreeMap::new(); edge_count];
    let edge_prop_count = cursor.u64()? as usize;
    for _ in 0..edge_prop_count {
        let (owner, key, value) = read_prop_record(&mut cursor)?;
        if let Some(props) = edge_props.get_mut(owner as usize) {
            props.insert(key, value);
        }
    }
    Ok((node_props, edge_props))
}

fn write_prop_record<W: Write>(
    file: &mut W,
    owner: u32,
    key: StringId,
    value: PropertyValue,
) -> Result<()> {
    write_u32(file, owner)?;
    write_u32(file, key)?;
    match value {
        PropertyValue::String(value) => {
            file.write_all(&[1])?;
            write_u64(file, value as u64)?;
        }
        PropertyValue::Bool(value) => {
            file.write_all(&[2])?;
            write_u64(file, if value { 1 } else { 0 })?;
        }
        PropertyValue::I64(value) => {
            file.write_all(&[3])?;
            write_u64(file, u64::from_le_bytes(value.to_le_bytes()))?;
        }
        PropertyValue::U64(value) => {
            file.write_all(&[4])?;
            write_u64(file, value)?;
        }
        PropertyValue::F64(value) => {
            file.write_all(&[5])?;
            write_u64(file, value.to_bits())?;
        }
    }
    Ok(())
}

fn read_prop_record(cursor: &mut Cursor<'_>) -> Result<(u32, StringId, PropertyValue)> {
    let owner = cursor.u32()?;
    let key = cursor.u32()?;
    let kind = cursor.u8()?;
    let raw = cursor.u64()?;
    let value = match kind {
        1 => PropertyValue::String(raw as StringId),
        2 => PropertyValue::Bool(raw != 0),
        3 => PropertyValue::I64(i64::from_le_bytes(raw.to_le_bytes())),
        4 => PropertyValue::U64(raw),
        5 => PropertyValue::F64(f64::from_bits(raw)),
        _ => bail!("unknown property value kind: {kind}"),
    };
    Ok((owner, key, value))
}

fn write_adjacency(path: &Path, adjacency: &CsrAdjacency) -> Result<()> {
    let mut file = BufWriter::new(create_private_file(path)?);
    file.write_all(ADJ_MAGIC)?;
    write_u32(&mut file, adjacency.offsets.len().saturating_sub(1) as u32)?;
    write_u32(&mut file, adjacency.edge_ids.len() as u32)?;
    for value in &adjacency.offsets {
        write_u32(&mut file, *value)?;
    }
    for value in &adjacency.edge_ids {
        write_u32(&mut file, *value)?;
    }
    for value in &adjacency.targets {
        write_u32(&mut file, *value)?;
    }
    for value in &adjacency.edge_kinds {
        write_u16(&mut file, value.to_u16())?;
    }
    Ok(())
}

fn write_indexes(path: &Path, graph: &Graph) -> Result<()> {
    let summary = serde_json::json!({
        "kind_index": graph.kind_index.iter().map(|(kind, bitmap)| {
            serde_json::json!({"kind": kind.as_str(), "count": bitmap.len()})
        }).collect::<Vec<_>>(),
        "property_bitmaps": graph.property_bitmaps.iter().map(|(name, bitmap)| {
            serde_json::json!({"name": name, "count": bitmap.len()})
        }).collect::<Vec<_>>()
    });
    write_private_file(path, &serde_json::to_vec_pretty(&summary)?)
}

fn checksum_cache_sections(path: &Path) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    for file in [
        "strings.bin",
        "nodes.bin",
        "edges.bin",
        "props.bin",
        "adj_out.bin",
        "adj_in.bin",
        "indexes.bin",
    ] {
        let mut section = File::open(path.join(file))?;
        let mut buf = [0u8; 8192];
        loop {
            let read = section.read(&mut buf)?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn mmap_read(path: &Path) -> Result<Mmap> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    // memmap2 requires unsafe because the OS may mutate mapped files externally. ABH maps cache
    // sections read-only after validating the manifest and never exposes mutable aliases.
    unsafe { MmapOptions::new().map(&file) }
        .with_context(|| format!("memory-mapping {}", path.display()))
}

fn optional_string(value: Option<StringId>) -> u32 {
    value.unwrap_or(NONE_STRING)
}

fn raw_string(value: u32) -> Option<StringId> {
    (value != NONE_STRING).then_some(value)
}

fn write_u16<W: Write>(file: &mut W, value: u16) -> Result<()> {
    file.write_all(&value.to_le_bytes())?;
    Ok(())
}

fn write_u32<W: Write>(file: &mut W, value: u32) -> Result<()> {
    file.write_all(&value.to_le_bytes())?;
    Ok(())
}

fn write_u64<W: Write>(file: &mut W, value: u64) -> Result<()> {
    file.write_all(&value.to_le_bytes())?;
    Ok(())
}

struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn expect_magic(&mut self, magic: &[u8; 8]) -> Result<()> {
        let actual = self.bytes(8)?;
        ensure!(actual == magic.as_slice(), "cache section magic mismatch");
        Ok(())
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .context("cache cursor overflow")?;
        ensure!(end <= self.data.len(), "truncated cache section");
        let bytes = &self.data[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let mut bytes = [0u8; 2];
        bytes.copy_from_slice(self.bytes(2)?);
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32> {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(self.bytes(4)?);
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64> {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(self.bytes(8)?);
        Ok(u64::from_le_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abh_graph::{GraphBuilder, NodeDraft};

    #[test]
    fn cache_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "abh-cache-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut builder = GraphBuilder::new();
        let mut draft = NodeDraft::new(NodeKind::User, "alice");
        draft.object_id = Some("S-1".to_owned());
        draft.sid = Some("S-1".to_owned());
        draft.flags = NodeFlags(NodeFlags::ENABLED);
        builder.add_or_get_node(draft).unwrap();
        let graph = builder.finish().unwrap();
        write_cache(
            &dir,
            &graph,
            &WriteOptions {
                force: true,
                source_files: vec!["unit.json".to_owned()],
            },
        )
        .unwrap();
        let loaded = read_cache(&dir).unwrap();
        assert_eq!(loaded.nodes.len(), 1);
        assert_eq!(loaded.node_name(0), "alice");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn owned_nodes_can_be_updated_without_rewriting_the_graph() {
        let dir = std::env::temp_dir().join(format!(
            "abh-cache-owned-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut builder = GraphBuilder::new();
        let alice = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "alice"))
            .unwrap();
        let bob = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "bob"))
            .unwrap();
        let graph = builder.finish().unwrap();
        write_cache(&dir, &graph, &WriteOptions::default()).unwrap();

        write_owned_nodes(&dir, [bob]).unwrap();
        let loaded = read_cache(&dir).unwrap();
        assert!(!loaded.node(alice).unwrap().flags.contains(NodeFlags::OWNED));
        assert!(loaded.node(bob).unwrap().flags.contains(NodeFlags::OWNED));
        assert_eq!(loaded.bitmap("owned").iter().collect::<Vec<_>>(), vec![bob]);

        write_owned_nodes(&dir, []).unwrap();
        let loaded = read_cache(&dir).unwrap();
        assert!(loaded.bitmap("owned").is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn cache_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("abh-cache-permissions-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let graph = GraphBuilder::new().finish().unwrap();
        write_cache(&dir, &graph, &WriteOptions::default()).unwrap();

        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for name in [
            "manifest.json",
            "strings.bin",
            "nodes.bin",
            "edges.bin",
            "props.bin",
            "adj_out.bin",
            "adj_in.bin",
            "indexes.bin",
            OWNED_FILE,
        ] {
            assert_eq!(
                fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777,
                0o600,
                "{name} should only be readable and writable by its owner"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
