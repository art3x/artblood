use abh_schema::{
    is_tier_zero_name, normalize_identity, EdgeFlags, EdgeId, EdgeKind, NodeFlags, NodeId,
    NodeKind, NodeRecord, PropertyValue, StringId,
};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GraphError {
    #[error("too many nodes for u32 NodeId space")]
    TooManyNodes,
    #[error("too many edges for u32 EdgeId space")]
    TooManyEdges,
    #[error("too many strings for u32 StringId space")]
    TooManyStrings,
    #[error("node id {0} is out of range")]
    NodeOutOfRange(NodeId),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StringInterner {
    strings: Vec<String>,
    lookup: HashMap<String, StringId>,
}

impl StringInterner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern(&mut self, value: impl AsRef<str>) -> Result<StringId, GraphError> {
        let value = value.as_ref();
        if let Some(id) = self.lookup.get(value) {
            return Ok(*id);
        }
        let id = self
            .strings
            .len()
            .try_into()
            .map_err(|_| GraphError::TooManyStrings)?;
        self.strings.push(value.to_owned());
        self.lookup.insert(value.to_owned(), id);
        Ok(id)
    }

    pub fn get(&self, id: StringId) -> Option<&str> {
        self.strings.get(id as usize).map(String::as_str)
    }

    pub fn strings(&self) -> &[String] {
        &self.strings
    }

    pub fn into_strings(self) -> Vec<String> {
        self.strings
    }

    pub fn from_strings(strings: Vec<String>) -> Result<Self, GraphError> {
        let mut lookup = HashMap::with_capacity(strings.len());
        for (idx, value) in strings.iter().enumerate() {
            let id = idx.try_into().map_err(|_| GraphError::TooManyStrings)?;
            lookup.insert(value.clone(), id);
        }
        Ok(Self { strings, lookup })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CsrAdjacency {
    pub offsets: Vec<u32>,
    pub edge_ids: Vec<EdgeId>,
    pub targets: Vec<NodeId>,
    pub edge_kinds: Vec<EdgeKind>,
}

impl CsrAdjacency {
    pub fn empty(node_count: usize) -> Self {
        Self {
            offsets: vec![0; node_count + 1],
            edge_ids: Vec::new(),
            targets: Vec::new(),
            edge_kinds: Vec::new(),
        }
    }

    pub fn edges_for(&self, node: NodeId) -> impl Iterator<Item = (EdgeId, NodeId, EdgeKind)> + '_ {
        let idx = node as usize;
        let start = self.offsets.get(idx).copied().unwrap_or(0) as usize;
        let end = self.offsets.get(idx + 1).copied().unwrap_or(start as u32) as usize;
        (start..end).map(|pos| (self.edge_ids[pos], self.targets[pos], self.edge_kinds[pos]))
    }
}

#[derive(Debug, Clone, Default)]
pub struct Graph {
    pub strings: StringInterner,
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<abh_schema::EdgeRecord>,
    pub node_props: Vec<BTreeMap<StringId, PropertyValue>>,
    pub edge_props: Vec<BTreeMap<StringId, PropertyValue>>,
    pub name_index: HashMap<String, Vec<NodeId>>,
    pub sid_index: HashMap<String, NodeId>,
    pub object_id_index: HashMap<String, NodeId>,
    pub distinguished_name_index: HashMap<String, NodeId>,
    pub kind_index: HashMap<NodeKind, RoaringBitmap>,
    pub property_bitmaps: HashMap<String, RoaringBitmap>,
    pub csr_out: CsrAdjacency,
    pub csr_in: CsrAdjacency,
}

impl Graph {
    pub fn new() -> Self {
        Self {
            csr_out: CsrAdjacency::empty(0),
            csr_in: CsrAdjacency::empty(0),
            ..Self::default()
        }
    }

    pub fn from_parts(
        strings: Vec<String>,
        nodes: Vec<NodeRecord>,
        edges: Vec<abh_schema::EdgeRecord>,
        node_props: Vec<BTreeMap<StringId, PropertyValue>>,
        edge_props: Vec<BTreeMap<StringId, PropertyValue>>,
    ) -> Result<Self, GraphError> {
        let strings = StringInterner::from_strings(strings)?;
        let mut graph = Self {
            strings,
            nodes,
            edges,
            node_props,
            edge_props,
            ..Self::new()
        };
        graph.rebuild_indexes()?;
        Ok(graph)
    }

    pub fn node(&self, id: NodeId) -> Option<&NodeRecord> {
        self.nodes.get(id as usize)
    }

    pub fn edge(&self, id: EdgeId) -> Option<&abh_schema::EdgeRecord> {
        self.edges.get(id as usize)
    }

    pub fn str(&self, id: StringId) -> &str {
        self.strings.get(id).unwrap_or("<bad-string-ref>")
    }

    pub fn node_name(&self, id: NodeId) -> &str {
        self.node(id)
            .map(|node| self.str(node.primary_name))
            .unwrap_or("<bad-node-ref>")
    }

    pub fn resolve_node(&self, value: &str) -> Option<NodeId> {
        if let Ok(id) = value.parse::<NodeId>() {
            if self.node(id).is_some() {
                return Some(id);
            }
        }
        let key = normalize_identity(value);
        self.object_id_index
            .get(&key)
            .or_else(|| self.sid_index.get(&key))
            .or_else(|| self.distinguished_name_index.get(&key))
            .copied()
            .or_else(|| {
                self.name_index
                    .get(&key)
                    .and_then(|ids| ids.first().copied())
            })
    }

    pub fn resolve_nodes(&self, value: &str) -> Vec<NodeId> {
        if value.eq_ignore_ascii_case("owned") {
            return self.bitmap("owned").iter().collect();
        }
        if value.eq_ignore_ascii_case("tier0") || value.eq_ignore_ascii_case("tier-zero") {
            return self.bitmap("tier_zero").iter().collect();
        }
        if let Some(id) = self.resolve_node(value) {
            vec![id]
        } else {
            Vec::new()
        }
    }

    pub fn bitmap(&self, name: &str) -> RoaringBitmap {
        self.property_bitmaps
            .get(&name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }

    pub fn property_key_id(&self, key: &str) -> Option<StringId> {
        self.strings.lookup.get(key).copied()
    }

    pub fn node_property(&self, id: NodeId, key: &str) -> Option<&PropertyValue> {
        let key_id = self.property_key_id(key)?;
        self.node_props.get(id as usize)?.get(&key_id)
    }

    pub fn edge_property(&self, id: EdgeId, key: &str) -> Option<&PropertyValue> {
        let key_id = self.property_key_id(key)?;
        self.edge_props.get(id as usize)?.get(&key_id)
    }

    pub fn node_property_ci(&self, id: NodeId, key: &str) -> Option<&PropertyValue> {
        let normalized = canonical_property_key(key);
        self.node_props
            .get(id as usize)?
            .iter()
            .find_map(|(prop_key, value)| {
                (canonical_property_key(self.str(*prop_key)) == normalized).then_some(value)
            })
    }

    pub fn edge_property_ci(&self, id: EdgeId, key: &str) -> Option<&PropertyValue> {
        let normalized = canonical_property_key(key);
        self.edge_props
            .get(id as usize)?
            .iter()
            .find_map(|(prop_key, value)| {
                (canonical_property_key(self.str(*prop_key)) == normalized).then_some(value)
            })
    }

    pub fn property_as_bool(&self, value: &PropertyValue) -> Option<bool> {
        property_value_as_bool(&self.strings, value)
    }

    pub fn node_property_bool_ci(&self, id: NodeId, key: &str) -> Option<bool> {
        self.property_as_bool(self.node_property_ci(id, key)?)
    }

    pub fn node_enabled(&self, id: NodeId) -> Option<bool> {
        let node = self.node(id)?;
        if !matches!(node.kind, NodeKind::User | NodeKind::Computer) {
            return None;
        }
        if let Some(value) = self.node_property_ci(id, "enabled") {
            return self.property_as_bool(value);
        }
        Some(node.flags.contains(NodeFlags::ENABLED))
    }

    pub fn has_effective_bitmap(&self, node_id: NodeId, bitmap: &str) -> bool {
        let Some(targets) = self.property_bitmaps.get(&bitmap.to_ascii_lowercase()) else {
            return false;
        };
        if targets.contains(node_id) {
            return true;
        }
        let mut seen = HashSet::from([node_id]);
        let mut stack = vec![node_id];
        while let Some(current) = stack.pop() {
            for edge in self.outgoing_edges(current) {
                if edge.kind != EdgeKind::MemberOf || !seen.insert(edge.dst) {
                    continue;
                }
                if targets.contains(edge.dst) {
                    return true;
                }
                stack.push(edge.dst);
            }
        }
        false
    }

    pub fn is_effective_domain_controller(&self, id: NodeId) -> bool {
        let Some(node) = self.node(id) else {
            return false;
        };
        if node.kind != NodeKind::Computer {
            return false;
        }
        if node.flags.contains(NodeFlags::DOMAIN_CONTROLLER)
            || self.node_property_bool_ci(id, "isdc") == Some(true)
            || self.node_property_bool_ci(id, "domaincontroller") == Some(true)
        {
            return true;
        }
        self.outgoing_edges(id).any(|edge| {
            edge.kind == EdgeKind::MemberOf && self.is_domain_controller_group(edge.dst)
        })
    }

    fn is_domain_controller_group(&self, id: NodeId) -> bool {
        let Some(node) = self.node(id) else {
            return false;
        };
        if node.kind != NodeKind::Group {
            return false;
        }
        let sid = node
            .sid
            .or(node.object_id)
            .map(|value| self.str(value))
            .unwrap_or_default();
        if ["-498", "-516", "-521", "-522"]
            .iter()
            .any(|rid| sid.ends_with(rid))
        {
            return true;
        }
        let short_name = self.node_name(id).split('@').next().unwrap_or_default();
        matches!(
            short_name.trim().to_ascii_uppercase().as_str(),
            "DOMAIN CONTROLLERS"
                | "READ-ONLY DOMAIN CONTROLLERS"
                | "ENTERPRISE READ-ONLY DOMAIN CONTROLLERS"
                | "CLONEABLE DOMAIN CONTROLLERS"
        )
    }

    pub fn property_as_string(&self, value: &PropertyValue) -> String {
        match value {
            PropertyValue::String(id) => self.str(*id).to_owned(),
            PropertyValue::Bool(value) => value.to_string(),
            PropertyValue::I64(value) => value.to_string(),
            PropertyValue::U64(value) => value.to_string(),
            PropertyValue::F64(value) => value.to_string(),
        }
    }

    pub fn rebuild_indexes(&mut self) -> Result<(), GraphError> {
        self.name_index.clear();
        self.sid_index.clear();
        self.object_id_index.clear();
        self.distinguished_name_index.clear();
        self.kind_index.clear();
        self.property_bitmaps.clear();

        for idx in 0..self.nodes.len() {
            let node = self.nodes[idx].clone();
            let id = node.id;
            if self.node_props.len() <= id as usize {
                return Err(GraphError::NodeOutOfRange(id));
            }
            self.kind_index.entry(node.kind).or_default().insert(id);
            let name = self.str(node.primary_name).to_owned();
            self.name_index
                .entry(normalize_identity(&name))
                .or_default()
                .push(id);
            if let Some(string_id) = node.object_id {
                let value = self.str(string_id).to_owned();
                self.object_id_index.insert(normalize_identity(&value), id);
            }
            if let Some(string_id) = node.sid {
                let value = self.str(string_id).to_owned();
                self.sid_index.insert(normalize_identity(&value), id);
            }
            if let Some(string_id) = node.distinguished_name {
                let value = self.str(string_id).to_owned();
                self.distinguished_name_index
                    .insert(normalize_identity(&value), id);
            }
            self.index_node_flags(id, &node);
            self.index_node_properties(id);
        }

        self.build_adjacency()?;
        Ok(())
    }

    fn index_node_flags(&mut self, id: NodeId, node: &NodeRecord) {
        let mut insert = |name: &str| {
            self.property_bitmaps
                .entry(name.to_owned())
                .or_default()
                .insert(id);
        };
        if node.flags.contains(NodeFlags::OWNED) {
            insert("owned");
        }
        if node.flags.contains(NodeFlags::HIGH_VALUE) {
            insert("high_value");
        }
        if node.flags.contains(NodeFlags::TIER_ZERO) {
            insert("tier_zero");
        }
        if node.flags.contains(NodeFlags::ENABLED) {
            insert("enabled");
        } else if node.kind == NodeKind::User || node.kind == NodeKind::Computer {
            insert("disabled");
        }
        if node.flags.contains(NodeFlags::KERBEROASTABLE) {
            insert("kerberoastable");
        }
        if node.flags.contains(NodeFlags::ASREP_ROASTABLE) {
            insert("asrep_roastable");
        }
        if node.flags.contains(NodeFlags::DOMAIN_CONTROLLER) {
            insert("domain_controllers");
        }
        match node.kind {
            NodeKind::User => insert("users"),
            NodeKind::Group => insert("groups"),
            NodeKind::Computer => insert("computers"),
            NodeKind::CertTemplate => insert("cert_templates"),
            NodeKind::EnterpriseCA => insert("enterprise_cas"),
            _ => {}
        }
    }

    fn index_node_properties(&mut self, id: NodeId) {
        let Some(props) = self.node_props.get(id as usize) else {
            return;
        };
        let entries: Vec<(String, bool)> = props
            .iter()
            .filter_map(|(key, value)| match value {
                PropertyValue::Bool(true) => Some((self.str(*key).to_ascii_lowercase(), true)),
                PropertyValue::U64(v) if *v != 0 => {
                    Some((self.str(*key).to_ascii_lowercase(), true))
                }
                PropertyValue::I64(v) if *v != 0 => {
                    Some((self.str(*key).to_ascii_lowercase(), true))
                }
                _ => None,
            })
            .collect();
        for (key, _) in entries {
            self.property_bitmaps.entry(key).or_default().insert(id);
        }
    }

    fn build_adjacency(&mut self) -> Result<(), GraphError> {
        let node_count = self.nodes.len();
        let mut out_counts = vec![0u32; node_count];
        let mut in_counts = vec![0u32; node_count];
        for edge in &self.edges {
            if edge.src as usize >= node_count {
                return Err(GraphError::NodeOutOfRange(edge.src));
            }
            if edge.dst as usize >= node_count {
                return Err(GraphError::NodeOutOfRange(edge.dst));
            }
            out_counts[edge.src as usize] += 1;
            in_counts[edge.dst as usize] += 1;
        }

        self.csr_out = build_csr(node_count, &out_counts, &self.edges, true);
        self.csr_in = build_csr(node_count, &in_counts, &self.edges, false);
        Ok(())
    }

    pub fn outgoing_edges(&self, node: NodeId) -> impl Iterator<Item = &abh_schema::EdgeRecord> {
        self.csr_out
            .edges_for(node)
            .filter_map(move |(edge_id, _, _)| self.edge(edge_id))
    }

    pub fn incoming_edges(&self, node: NodeId) -> impl Iterator<Item = &abh_schema::EdgeRecord> {
        self.csr_in
            .edges_for(node)
            .filter_map(move |(edge_id, _, _)| self.edge(edge_id))
    }
}

fn build_csr(
    node_count: usize,
    counts: &[u32],
    edges: &[abh_schema::EdgeRecord],
    outbound: bool,
) -> CsrAdjacency {
    let mut offsets = vec![0u32; node_count + 1];
    for idx in 0..node_count {
        offsets[idx + 1] = offsets[idx] + counts[idx];
    }

    let mut cursor = offsets[..node_count].to_vec();
    let mut edge_ids = vec![0; edges.len()];
    let mut targets = vec![0; edges.len()];
    let mut edge_kinds = vec![EdgeKind::Unknown; edges.len()];
    for edge in edges {
        let node = if outbound { edge.src } else { edge.dst } as usize;
        let pos = cursor[node] as usize;
        cursor[node] += 1;
        edge_ids[pos] = edge.id;
        targets[pos] = if outbound { edge.dst } else { edge.src };
        edge_kinds[pos] = edge.kind;
    }
    CsrAdjacency {
        offsets,
        edge_ids,
        targets,
        edge_kinds,
    }
}

#[derive(Debug, Default)]
pub struct GraphBuilder {
    strings: StringInterner,
    nodes: Vec<NodeRecord>,
    edges: Vec<abh_schema::EdgeRecord>,
    node_props: Vec<BTreeMap<StringId, PropertyValue>>,
    edge_props: Vec<BTreeMap<StringId, PropertyValue>>,
    identity_to_node: HashMap<String, NodeId>,
    edge_dedup: HashMap<(NodeId, NodeId, EdgeKind), EdgeId>,
}

#[derive(Debug, Clone)]
pub struct NodeDraft {
    pub kind: NodeKind,
    pub primary_name: String,
    pub object_id: Option<String>,
    pub sid: Option<String>,
    pub distinguished_name: Option<String>,
    pub flags: NodeFlags,
    pub props: BTreeMap<StringId, PropertyValue>,
}

impl NodeDraft {
    pub fn new(kind: NodeKind, primary_name: impl Into<String>) -> Self {
        Self {
            kind,
            primary_name: primary_name.into(),
            object_id: None,
            sid: None,
            distinguished_name: None,
            flags: NodeFlags::default(),
            props: BTreeMap::new(),
        }
    }
}

impl GraphBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern(&mut self, value: impl AsRef<str>) -> Result<StringId, GraphError> {
        self.strings.intern(value)
    }

    pub fn string(&self, id: StringId) -> Option<&str> {
        self.strings.get(id)
    }

    pub fn add_or_get_node(&mut self, mut draft: NodeDraft) -> Result<NodeId, GraphError> {
        let keys = identity_keys(
            &draft.primary_name,
            draft.object_id.as_deref(),
            draft.sid.as_deref(),
            draft.distinguished_name.as_deref(),
            draft.kind,
        );
        for key in &keys {
            if let Some(id) = self.identity_to_node.get(key).copied() {
                self.merge_node(id, draft)?;
                for key in keys {
                    self.identity_to_node.insert(key, id);
                }
                return Ok(id);
            }
        }

        let id: NodeId = self
            .nodes
            .len()
            .try_into()
            .map_err(|_| GraphError::TooManyNodes)?;
        if draft.kind == NodeKind::Domain
            || draft.flags.contains(NodeFlags::DOMAIN_CONTROLLER)
            || is_tier_zero_name(&draft.primary_name)
        {
            draft.flags.set(NodeFlags::TIER_ZERO, true);
        }

        let primary_name = self.intern(&draft.primary_name)?;
        let object_id = draft
            .object_id
            .as_deref()
            .map(|value| self.intern(value))
            .transpose()?;
        let sid = draft
            .sid
            .as_deref()
            .map(|value| self.intern(value))
            .transpose()?;
        let distinguished_name = draft
            .distinguished_name
            .as_deref()
            .map(|value| self.intern(value))
            .transpose()?;
        let node = NodeRecord {
            id,
            kind: draft.kind,
            primary_name,
            object_id,
            sid,
            distinguished_name,
            flags: draft.flags,
            first_prop_offset: 0,
            prop_count: draft.props.len().min(u16::MAX as usize) as u16,
        };
        self.nodes.push(node);
        self.node_props.push(draft.props);
        for key in keys {
            self.identity_to_node.insert(key, id);
        }
        Ok(id)
    }

    fn merge_node(&mut self, id: NodeId, draft: NodeDraft) -> Result<(), GraphError> {
        let incoming_property_keys = draft
            .props
            .keys()
            .filter_map(|key| self.strings.get(*key))
            .map(canonical_property_key)
            .collect::<HashSet<_>>();
        let replaced_property_keys = self.node_props[id as usize]
            .keys()
            .filter(|key| {
                self.strings.get(**key).is_some_and(|key| {
                    incoming_property_keys.contains(&canonical_property_key(key))
                })
            })
            .copied()
            .collect::<Vec<_>>();
        let authoritative_flags = draft
            .props
            .iter()
            .filter_map(|(key, value)| {
                authoritative_node_flag(
                    self.strings.get(*key)?,
                    property_value_as_bool(&self.strings, value),
                )
            })
            .collect::<Vec<_>>();
        let incoming_is_tier_zero = draft.kind == NodeKind::Domain
            || draft.flags.contains(NodeFlags::DOMAIN_CONTROLLER)
            || is_tier_zero_name(&draft.primary_name);
        let incoming_is_placeholder = draft.props.iter().any(|(key, value)| {
            self.strings.get(*key) == Some("placeholder")
                && matches!(value, PropertyValue::Bool(true))
        });
        let existing_is_placeholder = self.node_props[id as usize].iter().any(|(key, value)| {
            self.strings.get(*key) == Some("placeholder")
                && matches!(value, PropertyValue::Bool(true))
        });
        let current_name = self
            .nodes
            .get(id as usize)
            .map(|node| self.strings.get(node.primary_name).unwrap_or_default())
            .unwrap_or_default();
        let replace_primary_name = (existing_is_placeholder && !incoming_is_placeholder)
            || (abh_schema::is_sid(current_name) && !abh_schema::is_sid(&draft.primary_name));
        let replacement_name = replace_primary_name
            .then(|| self.strings.intern(&draft.primary_name))
            .transpose()?;
        let node = self
            .nodes
            .get_mut(id as usize)
            .ok_or(GraphError::NodeOutOfRange(id))?;
        if let Some(primary_name) = replacement_name {
            node.primary_name = primary_name;
        }
        if node.kind == NodeKind::Unknown && draft.kind != NodeKind::Unknown {
            node.kind = draft.kind;
        }
        node.flags.0 |= draft.flags.0;
        for (flag, value) in authoritative_flags {
            node.flags.set(flag, value);
        }
        if incoming_is_tier_zero {
            node.flags.set(NodeFlags::TIER_ZERO, true);
        }
        if node.object_id.is_none() {
            node.object_id = draft
                .object_id
                .as_deref()
                .map(|value| self.strings.intern(value))
                .transpose()?;
        }
        if node.sid.is_none() {
            node.sid = draft
                .sid
                .as_deref()
                .map(|value| self.strings.intern(value))
                .transpose()?;
        }
        if node.distinguished_name.is_none() {
            node.distinguished_name = draft
                .distinguished_name
                .as_deref()
                .map(|value| self.strings.intern(value))
                .transpose()?;
        }
        if existing_is_placeholder && !incoming_is_placeholder {
            self.node_props[id as usize]
                .retain(|key, _| self.strings.get(*key) != Some("placeholder"));
        }
        for key in replaced_property_keys {
            self.node_props[id as usize].remove(&key);
        }
        self.node_props[id as usize].extend(draft.props);
        node.prop_count = self.node_props[id as usize].len().min(u16::MAX as usize) as u16;
        Ok(())
    }

    pub fn get_node_by_identity(&self, value: &str) -> Option<NodeId> {
        self.identity_to_node
            .get(&normalize_identity(value))
            .copied()
    }

    pub fn ensure_placeholder_node(
        &mut self,
        kind: NodeKind,
        object_id: &str,
    ) -> Result<NodeId, GraphError> {
        if let Some(id) = self.get_node_by_identity(object_id) {
            return Ok(id);
        }
        let mut props = BTreeMap::new();
        let key = self.intern("placeholder")?;
        props.insert(key, PropertyValue::Bool(true));
        let mut draft = NodeDraft::new(kind, object_id);
        draft.object_id = Some(object_id.to_owned());
        if abh_schema::is_sid(object_id) {
            draft.sid = Some(object_id.to_owned());
        }
        draft.props = props;
        self.add_or_get_node(draft)
    }

    pub fn add_edge(
        &mut self,
        src: NodeId,
        dst: NodeId,
        kind: EdgeKind,
        flags: EdgeFlags,
        props: BTreeMap<StringId, PropertyValue>,
    ) -> Result<EdgeId, GraphError> {
        let dedup = (src, dst, kind);
        if let Some(id) = self.edge_dedup.get(&dedup).copied() {
            let index = id as usize;
            let incoming_property_keys = props
                .keys()
                .filter_map(|key| self.strings.get(*key))
                .map(canonical_property_key)
                .collect::<HashSet<_>>();
            let replaced_property_keys = self.edge_props[index]
                .keys()
                .filter(|key| {
                    self.strings.get(**key).is_some_and(|key| {
                        incoming_property_keys.contains(&canonical_property_key(key))
                    })
                })
                .copied()
                .collect::<Vec<_>>();
            let inherited_key = self.intern("inherited")?;
            let tracks_inherited = self.edge_props[index].keys().any(|key| {
                canonical_property_key(self.strings.get(*key).unwrap_or_default()) == "inherited"
            }) || incoming_property_keys.contains("inherited");
            let inherited = self.edges[index].flags.contains(EdgeFlags::INHERITED)
                && flags.contains(EdgeFlags::INHERITED);

            self.edges[index].flags.0 |= flags.0;
            self.edges[index].flags.set(EdgeFlags::INHERITED, inherited);
            for key in replaced_property_keys {
                self.edge_props[index].remove(&key);
            }
            self.edge_props[index].extend(props);
            if tracks_inherited {
                let merged_inherited = self.edges[index].flags.contains(EdgeFlags::INHERITED);
                self.edge_props[index].insert(inherited_key, PropertyValue::Bool(merged_inherited));
            }
            self.edges[index].prop_count =
                self.edge_props[index].len().min(u16::MAX as usize) as u16;
            return Ok(id);
        }
        let id: EdgeId = self
            .edges
            .len()
            .try_into()
            .map_err(|_| GraphError::TooManyEdges)?;
        self.edge_dedup.insert(dedup, id);
        self.edges.push(abh_schema::EdgeRecord {
            id,
            src,
            dst,
            kind,
            flags,
            first_prop_offset: 0,
            prop_count: props.len().min(u16::MAX as usize) as u16,
        });
        self.edge_props.push(props);
        Ok(id)
    }

    pub fn finish(self) -> Result<Graph, GraphError> {
        Graph::from_parts(
            self.strings.into_strings(),
            self.nodes,
            self.edges,
            self.node_props,
            self.edge_props,
        )
    }
}

/// Rebuilds one graph from several normalized graphs while preserving identities,
/// properties, flags, and edge deduplication semantics.
pub fn merge_graphs<'a>(graphs: impl IntoIterator<Item = &'a Graph>) -> Result<Graph, GraphError> {
    let mut builder = GraphBuilder::new();
    for graph in graphs {
        let mut node_ids = Vec::with_capacity(graph.nodes.len());
        for node in &graph.nodes {
            let mut draft = NodeDraft::new(node.kind, graph.str(node.primary_name));
            draft.object_id = node.object_id.map(|id| graph.str(id).to_owned());
            draft.sid = node.sid.map(|id| graph.str(id).to_owned());
            draft.distinguished_name = node.distinguished_name.map(|id| graph.str(id).to_owned());
            draft.flags = node.flags;
            draft.props =
                copy_properties(&mut builder, graph, &graph.node_props[node.id as usize])?;
            node_ids.push(builder.add_or_get_node(draft)?);
        }
        for edge in &graph.edges {
            let source = *node_ids
                .get(edge.src as usize)
                .ok_or(GraphError::NodeOutOfRange(edge.src))?;
            let target = *node_ids
                .get(edge.dst as usize)
                .ok_or(GraphError::NodeOutOfRange(edge.dst))?;
            let props = copy_properties(&mut builder, graph, &graph.edge_props[edge.id as usize])?;
            builder.add_edge(source, target, edge.kind, edge.flags, props)?;
        }
    }
    builder.finish()
}

fn copy_properties(
    builder: &mut GraphBuilder,
    graph: &Graph,
    properties: &BTreeMap<StringId, PropertyValue>,
) -> Result<BTreeMap<StringId, PropertyValue>, GraphError> {
    let mut copied = BTreeMap::new();
    for (key, value) in properties {
        let key = builder.intern(graph.str(*key))?;
        let value = match value {
            PropertyValue::String(id) => PropertyValue::String(builder.intern(graph.str(*id))?),
            PropertyValue::Bool(value) => PropertyValue::Bool(*value),
            PropertyValue::I64(value) => PropertyValue::I64(*value),
            PropertyValue::U64(value) => PropertyValue::U64(*value),
            PropertyValue::F64(value) => PropertyValue::F64(*value),
        };
        copied.insert(key, value);
    }
    Ok(copied)
}

fn property_value_as_bool(strings: &StringInterner, value: &PropertyValue) -> Option<bool> {
    match value {
        PropertyValue::Bool(value) => Some(*value),
        PropertyValue::I64(value) => Some(*value != 0),
        PropertyValue::U64(value) => Some(*value != 0),
        PropertyValue::F64(value) if value.is_finite() => Some(*value != 0.0),
        PropertyValue::F64(_) => None,
        PropertyValue::String(id) => {
            match strings
                .get(*id)
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "true" | "1" | "yes" | "y" => Some(true),
                "false" | "0" | "no" | "n" => Some(false),
                _ => None,
            }
        }
    }
}

fn canonical_property_key(value: &str) -> String {
    value.to_ascii_lowercase()
}

fn normalize_flag_key(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn authoritative_node_flag(key: &str, value: Option<bool>) -> Option<(u32, bool)> {
    let value = value?;
    let flag = match normalize_flag_key(key).as_str() {
        "enabled" => NodeFlags::ENABLED,
        "owned" => NodeFlags::OWNED,
        "highvalue" => NodeFlags::HIGH_VALUE,
        "tier0" | "tierzero" => NodeFlags::TIER_ZERO,
        "hasspn" | "kerberoastable" => NodeFlags::KERBEROASTABLE,
        "dontreqpreauth" | "asreproastable" => NodeFlags::ASREP_ROASTABLE,
        "haslaps" | "laps" => NodeFlags::LAPS,
        "isdc" | "domaincontroller" => NodeFlags::DOMAIN_CONTROLLER,
        "isaclprotected" | "aclinheritancedenied" => NodeFlags::ACL_PROTECTED,
        "deleted" | "isdeleted" => NodeFlags::DELETED,
        _ => return None,
    };
    Some((flag, value))
}

fn identity_keys(
    primary_name: &str,
    object_id: Option<&str>,
    sid: Option<&str>,
    distinguished_name: Option<&str>,
    kind: NodeKind,
) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(object_id) = object_id.filter(|value| !value.trim().is_empty()) {
        keys.push(normalize_identity(object_id));
    }
    if let Some(sid) = sid.filter(|value| !value.trim().is_empty()) {
        keys.push(normalize_identity(sid));
    }
    if let Some(dn) = distinguished_name.filter(|value| !value.trim().is_empty()) {
        keys.push(normalize_identity(dn));
    }
    if !primary_name.trim().is_empty() {
        keys.push(format!(
            "NAME:{}:{}",
            kind.as_str(),
            normalize_identity(primary_name)
        ));
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interns_strings_once() {
        let mut interner = StringInterner::new();
        let a = interner.intern("alice").unwrap();
        let b = interner.intern("alice").unwrap();
        assert_eq!(a, b);
        assert_eq!(interner.get(a), Some("alice"));
    }

    #[test]
    fn builds_indexes_and_csr() {
        let mut builder = GraphBuilder::new();
        let mut draft = NodeDraft::new(NodeKind::User, "alice@corp.local");
        draft.object_id = Some("S-1-1".to_owned());
        draft.sid = Some("S-1-1".to_owned());
        draft.flags = NodeFlags(NodeFlags::ENABLED | NodeFlags::OWNED);
        let alice = builder.add_or_get_node(draft).unwrap();
        let mut draft = NodeDraft::new(NodeKind::Group, "Domain Admins@corp.local");
        draft.object_id = Some("S-1-2".to_owned());
        draft.sid = Some("S-1-2".to_owned());
        let admins = builder.add_or_get_node(draft).unwrap();
        builder
            .add_edge(
                alice,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        assert_eq!(graph.resolve_node("S-1-1"), Some(alice));
        assert_eq!(graph.bitmap("owned").len(), 1);
        assert_eq!(graph.bitmap("tier_zero").len(), 1);
        assert_eq!(graph.outgoing_edges(alice).count(), 1);
    }

    #[test]
    fn merges_graphs_by_identity_and_preserves_owned_flags() {
        let mut first = GraphBuilder::new();
        let mut alice = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        alice.object_id = Some("S-1-5-21-1-1101".to_owned());
        alice.flags.set(NodeFlags::ENABLED, true);
        let alice = first.add_or_get_node(alice).unwrap();
        let admins = first
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ADMINS@CORP.LOCAL"))
            .unwrap();
        let first_source_key = first.intern("source").unwrap();
        let first_source = first.intern("collector-a_users.json").unwrap();
        let first_edge_props =
            BTreeMap::from([(first_source_key, PropertyValue::String(first_source))]);
        first
            .add_edge(
                alice,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                first_edge_props,
            )
            .unwrap();
        let first = first.finish().unwrap();

        let mut second = GraphBuilder::new();
        let mut alice = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        alice.object_id = Some("S-1-5-21-1-1101".to_owned());
        alice.flags.set(NodeFlags::OWNED, true);
        let alice = second.add_or_get_node(alice).unwrap();
        let admins = second
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ADMINS@CORP.LOCAL"))
            .unwrap();
        let bob = second
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let second_source_key = second.intern("source").unwrap();
        let second_source = second.intern("collector-b_groups.json").unwrap();
        let duplicate_edge_props =
            BTreeMap::from([(second_source_key, PropertyValue::String(second_source))]);
        second
            .add_edge(
                alice,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                duplicate_edge_props,
            )
            .unwrap();
        second
            .add_edge(
                bob,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let second = second.finish().unwrap();

        let merged = merge_graphs([&first, &second]).unwrap();

        assert_eq!(merged.nodes.len(), 3);
        assert_eq!(merged.edges.len(), 2);
        let alice = merged.resolve_node("S-1-5-21-1-1101").unwrap();
        assert!(merged
            .node(alice)
            .unwrap()
            .flags
            .contains(NodeFlags::ENABLED));
        assert!(merged.node(alice).unwrap().flags.contains(NodeFlags::OWNED));
        assert_eq!(merged.outgoing_edges(alice).count(), 1);
    }

    #[test]
    fn duplicate_edges_merge_properties_and_prefer_direct_aces() {
        let mut builder = GraphBuilder::new();
        let alice = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let admins = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ADMINS@CORP.LOCAL"))
            .unwrap();
        let source_key = builder.intern("source").unwrap();
        let inherited_key = builder.intern("inherited").unwrap();
        let evidence_key = builder.intern("evidence").unwrap();
        let first_source = builder.intern("collector-a_acls.json").unwrap();
        let second_source = builder.intern("collector-b_acls.json").unwrap();
        let evidence = builder.intern("second collection").unwrap();

        let mut inherited_flags = EdgeFlags::default();
        inherited_flags.set(EdgeFlags::INHERITED, true);
        let first_id = builder
            .add_edge(
                alice,
                admins,
                EdgeKind::GenericAll,
                inherited_flags,
                BTreeMap::from([
                    (source_key, PropertyValue::String(first_source)),
                    (inherited_key, PropertyValue::Bool(true)),
                ]),
            )
            .unwrap();
        let second_id = builder
            .add_edge(
                alice,
                admins,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::from([
                    (source_key, PropertyValue::String(second_source)),
                    (inherited_key, PropertyValue::Bool(false)),
                    (evidence_key, PropertyValue::String(evidence)),
                ]),
            )
            .unwrap();
        assert_eq!(first_id, second_id);

        let graph = builder.finish().unwrap();
        assert_eq!(graph.edges.len(), 1);
        let edge = &graph.edges[0];
        assert!(!edge.flags.contains(EdgeFlags::INHERITED));
        assert_eq!(
            graph.edge_props[0].get(&inherited_key),
            Some(&PropertyValue::Bool(false))
        );
        assert_eq!(
            graph.edge_props[0].get(&evidence_key),
            Some(&PropertyValue::String(evidence))
        );
    }

    #[test]
    fn real_node_replaces_sid_placeholder_name_and_registers_name_identity() {
        let mut builder = GraphBuilder::new();
        let sid = "S-1-5-21-2011815209-557191040-1566801441";
        let placeholder = builder
            .ensure_placeholder_node(NodeKind::Domain, sid)
            .unwrap();
        let mut domain = NodeDraft::new(NodeKind::Domain, "CYBER.LOCAL");
        domain.object_id = Some(sid.to_owned());
        domain.sid = Some(sid.to_owned());
        assert_eq!(builder.add_or_get_node(domain).unwrap(), placeholder);
        assert_eq!(
            builder
                .add_or_get_node(NodeDraft::new(NodeKind::Domain, "CYBER.LOCAL"))
                .unwrap(),
            placeholder
        );

        let graph = builder.finish().unwrap();
        assert_eq!(graph.node_name(placeholder), "CYBER.LOCAL");
        assert_eq!(graph.resolve_node("CYBER.LOCAL"), Some(placeholder));
    }

    #[test]
    fn authoritative_false_property_clears_stale_merged_flag() {
        let mut builder = GraphBuilder::new();
        let enabled_key = builder.intern("Enabled").unwrap();
        let lowercase_enabled_key = builder.intern("enabled").unwrap();
        let mut first = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        first.object_id = Some("S-1-5-21-1-1101".to_owned());
        first.flags.set(NodeFlags::ENABLED, true);
        first.props.insert(enabled_key, PropertyValue::Bool(true));
        let alice = builder.add_or_get_node(first).unwrap();

        let mut second = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        second.object_id = Some("S-1-5-21-1-1101".to_owned());
        second
            .props
            .insert(lowercase_enabled_key, PropertyValue::Bool(false));
        assert_eq!(builder.add_or_get_node(second).unwrap(), alice);

        let graph = builder.finish().unwrap();
        assert!(!graph
            .node(alice)
            .unwrap()
            .flags
            .contains(NodeFlags::ENABLED));
        assert_eq!(graph.node_property_bool_ci(alice, "enabled"), Some(false));
    }

    #[test]
    fn effective_domain_controller_uses_group_membership() {
        let mut builder = GraphBuilder::new();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "DC01.CORP.LOCAL"))
            .unwrap();
        let mut group = NodeDraft::new(NodeKind::Group, "RENAMED@CORP.LOCAL");
        group.sid = Some("S-1-5-21-1-516".to_owned());
        let group = builder.add_or_get_node(group).unwrap();
        builder
            .add_edge(
                computer,
                group,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();

        let graph = builder.finish().unwrap();
        assert!(graph.is_effective_domain_controller(computer));
    }

    #[test]
    fn boolean_property_conversion_preserves_unknown_state() {
        let mut builder = GraphBuilder::new();
        let key = builder.intern("smbsigning").unwrap();
        let unknown = builder.intern("unknown").unwrap();
        let mut computer = NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL");
        computer.props.insert(key, PropertyValue::String(unknown));
        let computer = builder.add_or_get_node(computer).unwrap();
        let graph = builder.finish().unwrap();

        assert_eq!(graph.node_property_bool_ci(computer, "SMBSigning"), None);
    }

    #[test]
    fn high_value_does_not_implicitly_mean_tier_zero() {
        let mut builder = GraphBuilder::new();
        let mut target = NodeDraft::new(NodeKind::Group, "CRITICAL APP ADMINS@CORP.LOCAL");
        target.flags.set(NodeFlags::HIGH_VALUE, true);
        let target = builder.add_or_get_node(target).unwrap();
        let graph = builder.finish().unwrap();

        assert!(graph.bitmap("high_value").contains(target));
        assert!(!graph.bitmap("tier_zero").contains(target));
    }
}
