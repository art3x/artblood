use abh_graph::Graph;
use abh_schema::{EdgeId, EdgeKind, NodeId};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AlgorithmError {
    #[error("unknown edge profile: {0}")]
    UnknownProfile(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeProfile {
    All,
    Attack,
    Acl,
    Membership,
    Session,
    Admin,
    Cert,
    Azure,
}

impl EdgeProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Attack => "attack",
            Self::Acl => "acl",
            Self::Membership => "membership",
            Self::Session => "session",
            Self::Admin => "admin",
            Self::Cert => "cert",
            Self::Azure => "azure",
        }
    }

    pub fn allows(self, kind: EdgeKind) -> bool {
        match self {
            Self::All => true,
            Self::Attack => is_attack_edge(kind),
            Self::Acl => is_acl_edge(kind),
            Self::Membership => matches!(kind, EdgeKind::MemberOf | EdgeKind::MemberOfLocalGroup),
            Self::Session => kind == EdgeKind::HasSession,
            Self::Admin => matches!(
                kind,
                EdgeKind::AdminTo
                    | EdgeKind::CanRDP
                    | EdgeKind::CanPSRemote
                    | EdgeKind::ExecuteDCOM
                    | EdgeKind::SQLAdmin
            ),
            Self::Cert => is_cert_edge(kind),
            Self::Azure => is_azure_edge(kind),
        }
    }
}

impl fmt::Display for EdgeProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EdgeProfile {
    type Err = AlgorithmError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "attack" | "attack_path" | "attack-path" => Ok(Self::Attack),
            "acl" | "acls" => Ok(Self::Acl),
            "membership" | "group" | "groups" => Ok(Self::Membership),
            "session" | "sessions" => Ok(Self::Session),
            "admin" | "admins" => Ok(Self::Admin),
            "cert" | "certificate" | "adcs" => Ok(Self::Cert),
            "azure" => Ok(Self::Azure),
            _ => Err(AlgorithmError::UnknownProfile(value.to_owned())),
        }
    }
}

pub fn is_acl_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::GenericAll
            | EdgeKind::GenericWrite
            | EdgeKind::WriteDacl
            | EdgeKind::WriteOwner
            | EdgeKind::WriteOwnerRaw
            | EdgeKind::Owns
            | EdgeKind::AddMember
            | EdgeKind::AddSelf
            | EdgeKind::ForceChangePassword
            | EdgeKind::AddAllowedToAct
            | EdgeKind::AddKeyCredentialLink
            | EdgeKind::ReadGMSAPassword
            | EdgeKind::WriteSPN
            | EdgeKind::WriteGPLink
            | EdgeKind::WriteAccountRestrictions
            | EdgeKind::AllExtendedRights
            | EdgeKind::GetChanges
            | EdgeKind::GetChangesAll
            | EdgeKind::GetChangesInFilteredSet
    )
}

pub fn is_cert_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::Enroll
            | EdgeKind::AutoEnroll
            | EdgeKind::ManageCA
            | EdgeKind::ManageCertificates
            | EdgeKind::ESC1
            | EdgeKind::ESC2
            | EdgeKind::ESC3
            | EdgeKind::ESC4
            | EdgeKind::ESC5
            | EdgeKind::ESC6
            | EdgeKind::ESC7
            | EdgeKind::ESC8
            | EdgeKind::ESC9
            | EdgeKind::ESC10
            | EdgeKind::ESC11
            | EdgeKind::ADCSESC10a
            | EdgeKind::ADCSESC10b
            | EdgeKind::GoldenCert
    )
}

pub fn is_azure_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::AzureMemberOf
            | EdgeKind::AzureAddMembers
            | EdgeKind::AzureAdmin
            | EdgeKind::AzureOwner
            | EdgeKind::AzureContributor
    )
}

pub fn is_attack_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::MemberOf
            | EdgeKind::MemberOfLocalGroup
            | EdgeKind::AdminTo
            | EdgeKind::HasSession
            | EdgeKind::GenericAll
            | EdgeKind::GenericWrite
            | EdgeKind::WriteDacl
            | EdgeKind::WriteOwner
            | EdgeKind::WriteOwnerRaw
            | EdgeKind::Owns
            | EdgeKind::AddMember
            | EdgeKind::AddSelf
            | EdgeKind::ForceChangePassword
            | EdgeKind::AllowedToDelegate
            | EdgeKind::AllowedToAct
            | EdgeKind::CanRDP
            | EdgeKind::CanPSRemote
            | EdgeKind::ExecuteDCOM
            | EdgeKind::ReadLAPSPassword
            | EdgeKind::SyncLAPSPassword
            | EdgeKind::AddAllowedToAct
            | EdgeKind::AddKeyCredentialLink
            | EdgeKind::DumpSMSAPassword
            | EdgeKind::ReadGMSAPassword
            | EdgeKind::SQLAdmin
            | EdgeKind::WriteSPN
            | EdgeKind::WriteGPLink
            | EdgeKind::WriteAccountRestrictions
            | EdgeKind::AllExtendedRights
            | EdgeKind::GetChanges
            | EdgeKind::GetChangesAll
            | EdgeKind::GetChangesInFilteredSet
            | EdgeKind::HasSIDHistory
    ) || is_cert_edge(kind)
        || is_azure_edge(kind)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathStep {
    pub edge_id: EdgeId,
    pub src: NodeId,
    pub dst: NodeId,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathResult {
    pub length: usize,
    pub nodes: Vec<NodeId>,
    pub edges: Vec<EdgeId>,
    pub steps: Vec<PathStep>,
    pub risk: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathOptions {
    pub profile: EdgeProfile,
    pub max_depth: usize,
    pub limit: usize,
}

impl Default for PathOptions {
    fn default() -> Self {
        Self {
            profile: EdgeProfile::Attack,
            max_depth: 8,
            limit: 10,
        }
    }
}

pub fn shortest_paths(
    graph: &Graph,
    starts: &[NodeId],
    targets: &[NodeId],
    options: PathOptions,
) -> Vec<PathResult> {
    if starts.is_empty() || targets.is_empty() || options.limit == 0 {
        return Vec::new();
    }
    let target_set: HashSet<NodeId> = targets.iter().copied().collect();
    let mut queue = VecDeque::new();
    let mut depth: HashMap<NodeId, usize> = HashMap::new();
    let mut parent: HashMap<NodeId, (NodeId, EdgeId)> = HashMap::new();
    let mut results = Vec::new();
    let mut found_targets = HashSet::new();

    for &start in starts {
        if graph.node(start).is_some() && depth.insert(start, 0).is_none() {
            queue.push_back(start);
        }
    }

    while let Some(node) = queue.pop_front() {
        let current_depth = depth[&node];
        if target_set.contains(&node) && !found_targets.contains(&node) {
            if let Some(path) = reconstruct_path(graph, starts, node, &parent) {
                results.push(path);
                found_targets.insert(node);
                if results.len() >= options.limit {
                    break;
                }
            }
        }
        if current_depth >= options.max_depth {
            continue;
        }
        for edge in graph.outgoing_edges(node) {
            if !options.profile.allows(edge.kind) {
                continue;
            }
            let next = edge.dst;
            if depth.contains_key(&next) {
                continue;
            }
            depth.insert(next, current_depth + 1);
            parent.insert(next, (node, edge.id));
            queue.push_back(next);
        }
    }

    results
}

fn reconstruct_path(
    graph: &Graph,
    starts: &[NodeId],
    target: NodeId,
    parent: &HashMap<NodeId, (NodeId, EdgeId)>,
) -> Option<PathResult> {
    let start_set: HashSet<NodeId> = starts.iter().copied().collect();
    let mut nodes = vec![target];
    let mut edges = Vec::new();
    let mut current = target;
    while !start_set.contains(&current) {
        let (prev, edge_id) = parent.get(&current).copied()?;
        nodes.push(prev);
        edges.push(edge_id);
        current = prev;
    }
    nodes.reverse();
    edges.reverse();
    let steps = edges
        .iter()
        .filter_map(|edge_id| {
            let edge = graph.edge(*edge_id)?;
            Some(PathStep {
                edge_id: *edge_id,
                src: edge.src,
                dst: edge.dst,
                kind: edge.kind,
            })
        })
        .collect::<Vec<_>>();
    Some(PathResult {
        length: edges.len(),
        nodes,
        edges,
        steps,
        risk: "selected source reaches selected target".to_owned(),
    })
}

pub fn expand_group_membership(graph: &Graph, roots: &[NodeId]) -> RoaringBitmap {
    let mut seen = RoaringBitmap::new();
    let mut queue = VecDeque::new();
    for &root in roots {
        if seen.insert(root) {
            queue.push_back(root);
        }
    }
    while let Some(node) = queue.pop_front() {
        for edge in graph.outgoing_edges(node) {
            if edge.kind != EdgeKind::MemberOf {
                continue;
            }
            if seen.insert(edge.dst) {
                queue.push_back(edge.dst);
            }
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;
    use abh_graph::{GraphBuilder, NodeDraft};
    use abh_schema::{EdgeFlags, NodeKind};
    use std::collections::BTreeMap;

    #[test]
    fn finds_shortest_path() {
        let mut builder = GraphBuilder::new();
        let mut draft = NodeDraft::new(NodeKind::User, "a");
        draft.object_id = Some("A".to_owned());
        let a = builder.add_or_get_node(draft).unwrap();
        let mut draft = NodeDraft::new(NodeKind::Group, "b");
        draft.object_id = Some("B".to_owned());
        let b = builder.add_or_get_node(draft).unwrap();
        let mut draft = NodeDraft::new(NodeKind::Computer, "c");
        draft.object_id = Some("C".to_owned());
        let c = builder.add_or_get_node(draft).unwrap();
        builder
            .add_edge(
                a,
                b,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                b,
                c,
                EdgeKind::AdminTo,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let paths = shortest_paths(&graph, &[a], &[c], PathOptions::default());
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].length, 2);
    }
}
