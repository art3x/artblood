use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

pub type NodeId = u32;
pub type EdgeId = u32;
pub type StringId = u32;

pub const NONE_STRING: StringId = u32::MAX;

#[derive(Debug, Clone, Error)]
#[error("unknown {kind} kind: {value}")]
pub struct ParseKindError {
    kind: &'static str,
    value: String,
}

impl ParseKindError {
    fn node(value: impl Into<String>) -> Self {
        Self {
            kind: "node",
            value: value.into(),
        }
    }

    fn edge(value: impl Into<String>) -> Self {
        Self {
            kind: "edge",
            value: value.into(),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[repr(u16)]
pub enum NodeKind {
    User = 1,
    Group = 2,
    Computer = 3,
    Domain = 4,
    OU = 5,
    GPO = 6,
    Container = 7,
    CertTemplate = 8,
    EnterpriseCA = 9,
    RootCA = 10,
    AIACA = 11,
    NTAuthStore = 12,
    AzureUser = 13,
    AzureGroup = 14,
    AzureApp = 15,
    AzureServicePrincipal = 16,
    AzureRole = 17,
    AzureTenant = 18,
    #[default]
    Unknown = 255,
}

impl NodeKind {
    pub fn from_sharphound_type(value: &str) -> Self {
        match normalize_kind_token(value).as_str() {
            "USER" | "USERS" => Self::User,
            "GROUP" | "GROUPS" => Self::Group,
            "COMPUTER" | "COMPUTERS" => Self::Computer,
            "DOMAIN" | "DOMAINS" => Self::Domain,
            "OU" | "OUS" | "ORGANIZATIONALUNIT" | "ORGANIZATIONALUNITS" => Self::OU,
            "GPO" | "GPOS" => Self::GPO,
            "CONTAINER" | "CONTAINERS" => Self::Container,
            "CERTTEMPLATE" | "CERTTEMPLATES" | "CERTIFICATETEMPLATE" | "CERTIFICATETEMPLATES" => {
                Self::CertTemplate
            }
            "ENTERPRISECA" | "ENTERPRISECAS" => Self::EnterpriseCA,
            "ROOTCA" | "ROOTCAS" => Self::RootCA,
            "AIACA" | "AIACAS" => Self::AIACA,
            "NTAUTHSTORE" | "NTAUTHSTORES" => Self::NTAuthStore,
            "AZUSER" | "AZUSERS" | "AZUREUSER" | "AZUREUSERS" => Self::AzureUser,
            "AZGROUP" | "AZGROUPS" | "AZUREGROUP" | "AZUREGROUPS" => Self::AzureGroup,
            "AZAPP" | "AZAPPS" | "AZUREAPP" | "AZUREAPPS" | "AZUREAPPLICATION"
            | "AZUREAPPLICATIONS" => Self::AzureApp,
            "AZSERVICEPRINCIPAL"
            | "AZSERVICEPRINCIPALS"
            | "AZURESERVICEPRINCIPAL"
            | "AZURESERVICEPRINCIPALS" => Self::AzureServicePrincipal,
            "AZROLE"
            | "AZROLES"
            | "AZUREROLE"
            | "AZUREROLES"
            | "AZUREROLEASSIGNMENT"
            | "AZUREROLEASSIGNMENTS" => Self::AzureRole,
            "AZTENANT" | "AZTENANTS" | "AZURETENANT" | "AZURETENANTS" => Self::AzureTenant,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Group => "Group",
            Self::Computer => "Computer",
            Self::Domain => "Domain",
            Self::OU => "OU",
            Self::GPO => "GPO",
            Self::Container => "Container",
            Self::CertTemplate => "CertTemplate",
            Self::EnterpriseCA => "EnterpriseCA",
            Self::RootCA => "RootCA",
            Self::AIACA => "AIACA",
            Self::NTAuthStore => "NTAuthStore",
            Self::AzureUser => "AzureUser",
            Self::AzureGroup => "AzureGroup",
            Self::AzureApp => "AzureApp",
            Self::AzureServicePrincipal => "AzureServicePrincipal",
            Self::AzureRole => "AzureRole",
            Self::AzureTenant => "AzureTenant",
            Self::Unknown => "Unknown",
        }
    }

    pub fn to_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(value: u16) -> Self {
        match value {
            1 => Self::User,
            2 => Self::Group,
            3 => Self::Computer,
            4 => Self::Domain,
            5 => Self::OU,
            6 => Self::GPO,
            7 => Self::Container,
            8 => Self::CertTemplate,
            9 => Self::EnterpriseCA,
            10 => Self::RootCA,
            11 => Self::AIACA,
            12 => Self::NTAuthStore,
            13 => Self::AzureUser,
            14 => Self::AzureGroup,
            15 => Self::AzureApp,
            16 => Self::AzureServicePrincipal,
            17 => Self::AzureRole,
            18 => Self::AzureTenant,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for NodeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NodeKind {
    type Err = ParseKindError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let kind = Self::from_sharphound_type(value);
        if kind == Self::Unknown && !value.eq_ignore_ascii_case("unknown") && value != "*" {
            Err(ParseKindError::node(value))
        } else {
            Ok(kind)
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[repr(u16)]
pub enum EdgeKind {
    MemberOf = 1,
    AdminTo = 2,
    HasSession = 3,
    GenericAll = 4,
    GenericWrite = 5,
    WriteDacl = 6,
    WriteOwner = 7,
    Owns = 8,
    AddMember = 9,
    ForceChangePassword = 10,
    AllowedToDelegate = 11,
    AllowedToAct = 12,
    CanRDP = 13,
    CanPSRemote = 14,
    ExecuteDCOM = 15,
    Contains = 16,
    GpLink = 17,
    ReadLAPSPassword = 18,
    SyncLAPSPassword = 19,
    AddAllowedToAct = 20,
    AddKeyCredentialLink = 21,
    DumpSMSAPassword = 22,
    SQLAdmin = 23,
    Enroll = 24,
    AutoEnroll = 25,
    ManageCA = 26,
    ManageCertificates = 27,
    ESC1 = 28,
    ESC2 = 29,
    ESC3 = 30,
    ESC4 = 31,
    ESC5 = 32,
    ESC6 = 33,
    ESC7 = 34,
    ESC8 = 35,
    ESC9 = 36,
    ESC10 = 37,
    ESC11 = 38,
    AzureMemberOf = 39,
    AzureAddMembers = 40,
    AzureAdmin = 41,
    AzureOwner = 42,
    AzureContributor = 43,
    AllExtendedRights = 44,
    GetChanges = 45,
    GetChangesAll = 46,
    GetChangesInFilteredSet = 47,
    HasSIDHistory = 48,
    SameForestTrust = 49,
    CrossForestTrust = 50,
    TrustedBy = 51,
    OwnsLimitedRights = 52,
    AddSelf = 53,
    ReadGMSAPassword = 54,
    WriteSPN = 55,
    MemberOfLocalGroup = 56,
    LocalToComputer = 57,
    ClaimSpecialIdentity = 58,
    WriteAccountRestrictions = 59,
    WriteOwnerRaw = 60,
    WriteGPLink = 61,
    ADCSESC10a = 62,
    ADCSESC10b = 63,
    GoldenCert = 64,
    #[default]
    Unknown = 255,
}

impl EdgeKind {
    pub fn from_right_name(value: &str) -> Self {
        match normalize_kind_token(value).as_str() {
            "MEMBEROF" => Self::MemberOf,
            "ADMINTO" | "LOCALADMIN" | "LOCALADMINS" => Self::AdminTo,
            "HASSESSION" => Self::HasSession,
            "GENERICALL" => Self::GenericAll,
            "GENERICWRITE" => Self::GenericWrite,
            "WRITEDACL" => Self::WriteDacl,
            "WRITEOWNER" => Self::WriteOwner,
            "WRITEOWNERRAW" => Self::WriteOwnerRaw,
            "OWNS" | "OWNER" => Self::Owns,
            "ADDMEMBER" | "ADDMEMBERS" => Self::AddMember,
            "ADDSELF" => Self::AddSelf,
            "FORCECHANGEPASSWORD" => Self::ForceChangePassword,
            "ALLOWEDTODELEGATE" => Self::AllowedToDelegate,
            "ALLOWEDTOACT" => Self::AllowedToAct,
            "CANRDP" | "REMOTEDESKTOPUSERS" => Self::CanRDP,
            "CANPSREMOTE" | "PSREMOTEUSERS" => Self::CanPSRemote,
            "EXECUTEDCOM" | "DCOMUSERS" => Self::ExecuteDCOM,
            "CONTAINS" | "CONTAINEDBY" | "CHILDOBJECTS" => Self::Contains,
            "GPLINK" | "LINKS" => Self::GpLink,
            "READLAPSPASSWORD" => Self::ReadLAPSPassword,
            "SYNCLAPSPASSWORD" => Self::SyncLAPSPassword,
            "ADDALLOWEDTOACT" => Self::AddAllowedToAct,
            "ADDKEYCREDENTIALLINK" => Self::AddKeyCredentialLink,
            "DUMPSMSAPASSWORD" => Self::DumpSMSAPassword,
            "READGMSAPASSWORD" => Self::ReadGMSAPassword,
            "SQLADMIN" => Self::SQLAdmin,
            "WRITESPN" => Self::WriteSPN,
            "MEMBEROFLOCALGROUP" => Self::MemberOfLocalGroup,
            "LOCALTOCOMPUTER" => Self::LocalToComputer,
            "CLAIMSPECIALIDENTITY" => Self::ClaimSpecialIdentity,
            "WRITEACCOUNTRESTRICTIONS" => Self::WriteAccountRestrictions,
            "WRITEGPLINK" => Self::WriteGPLink,
            "ADCSESC10A" => Self::ADCSESC10a,
            "ADCSESC10B" => Self::ADCSESC10b,
            "GOLDENCERT" => Self::GoldenCert,
            "ENROLL" => Self::Enroll,
            "AUTOENROLL" => Self::AutoEnroll,
            "MANAGECA" => Self::ManageCA,
            "MANAGECERTIFICATES" => Self::ManageCertificates,
            "ESC1" => Self::ESC1,
            "ESC2" => Self::ESC2,
            "ESC3" => Self::ESC3,
            "ESC4" => Self::ESC4,
            "ESC5" => Self::ESC5,
            "ESC6" => Self::ESC6,
            "ESC7" => Self::ESC7,
            "ESC8" => Self::ESC8,
            "ESC9" => Self::ESC9,
            "ESC10" => Self::ESC10,
            "ESC11" => Self::ESC11,
            "AZUREMEMBEROF" => Self::AzureMemberOf,
            "AZUREADDMEMBERS" => Self::AzureAddMembers,
            "AZUREADMIN" => Self::AzureAdmin,
            "AZUREOWNER" => Self::AzureOwner,
            "AZURECONTRIBUTOR" => Self::AzureContributor,
            "ALLEXTENDEDRIGHTS" => Self::AllExtendedRights,
            "GETCHANGES" => Self::GetChanges,
            "GETCHANGESALL" => Self::GetChangesAll,
            "GETCHANGESINFILTEREDSET" => Self::GetChangesInFilteredSet,
            "HASSIDHISTORY" => Self::HasSIDHistory,
            "SAMEFORESTTRUST" => Self::SameForestTrust,
            "CROSSFORESTTRUST" => Self::CrossForestTrust,
            "TRUSTEDBY" => Self::TrustedBy,
            "OWNSLIMITEDRIGHTS" => Self::OwnsLimitedRights,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MemberOf => "MemberOf",
            Self::AdminTo => "AdminTo",
            Self::HasSession => "HasSession",
            Self::GenericAll => "GenericAll",
            Self::GenericWrite => "GenericWrite",
            Self::WriteDacl => "WriteDacl",
            Self::WriteOwner => "WriteOwner",
            Self::Owns => "Owns",
            Self::AddMember => "AddMember",
            Self::ForceChangePassword => "ForceChangePassword",
            Self::AllowedToDelegate => "AllowedToDelegate",
            Self::AllowedToAct => "AllowedToAct",
            Self::CanRDP => "CanRDP",
            Self::CanPSRemote => "CanPSRemote",
            Self::ExecuteDCOM => "ExecuteDCOM",
            Self::Contains => "Contains",
            Self::GpLink => "GpLink",
            Self::ReadLAPSPassword => "ReadLAPSPassword",
            Self::SyncLAPSPassword => "SyncLAPSPassword",
            Self::AddAllowedToAct => "AddAllowedToAct",
            Self::AddKeyCredentialLink => "AddKeyCredentialLink",
            Self::DumpSMSAPassword => "DumpSMSAPassword",
            Self::SQLAdmin => "SQLAdmin",
            Self::Enroll => "Enroll",
            Self::AutoEnroll => "AutoEnroll",
            Self::ManageCA => "ManageCA",
            Self::ManageCertificates => "ManageCertificates",
            Self::ESC1 => "ESC1",
            Self::ESC2 => "ESC2",
            Self::ESC3 => "ESC3",
            Self::ESC4 => "ESC4",
            Self::ESC5 => "ESC5",
            Self::ESC6 => "ESC6",
            Self::ESC7 => "ESC7",
            Self::ESC8 => "ESC8",
            Self::ESC9 => "ESC9",
            Self::ESC10 => "ESC10",
            Self::ESC11 => "ESC11",
            Self::AzureMemberOf => "AzureMemberOf",
            Self::AzureAddMembers => "AzureAddMembers",
            Self::AzureAdmin => "AzureAdmin",
            Self::AzureOwner => "AzureOwner",
            Self::AzureContributor => "AzureContributor",
            Self::AllExtendedRights => "AllExtendedRights",
            Self::GetChanges => "GetChanges",
            Self::GetChangesAll => "GetChangesAll",
            Self::GetChangesInFilteredSet => "GetChangesInFilteredSet",
            Self::HasSIDHistory => "HasSIDHistory",
            Self::SameForestTrust => "SameForestTrust",
            Self::CrossForestTrust => "CrossForestTrust",
            Self::TrustedBy => "TrustedBy",
            Self::OwnsLimitedRights => "OwnsLimitedRights",
            Self::AddSelf => "AddSelf",
            Self::ReadGMSAPassword => "ReadGMSAPassword",
            Self::WriteSPN => "WriteSPN",
            Self::MemberOfLocalGroup => "MemberOfLocalGroup",
            Self::LocalToComputer => "LocalToComputer",
            Self::ClaimSpecialIdentity => "ClaimSpecialIdentity",
            Self::WriteAccountRestrictions => "WriteAccountRestrictions",
            Self::WriteOwnerRaw => "WriteOwnerRaw",
            Self::WriteGPLink => "WriteGPLink",
            Self::ADCSESC10a => "ADCSESC10a",
            Self::ADCSESC10b => "ADCSESC10b",
            Self::GoldenCert => "GoldenCert",
            Self::Unknown => "Unknown",
        }
    }

    pub fn to_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(value: u16) -> Self {
        match value {
            1 => Self::MemberOf,
            2 => Self::AdminTo,
            3 => Self::HasSession,
            4 => Self::GenericAll,
            5 => Self::GenericWrite,
            6 => Self::WriteDacl,
            7 => Self::WriteOwner,
            8 => Self::Owns,
            9 => Self::AddMember,
            10 => Self::ForceChangePassword,
            11 => Self::AllowedToDelegate,
            12 => Self::AllowedToAct,
            13 => Self::CanRDP,
            14 => Self::CanPSRemote,
            15 => Self::ExecuteDCOM,
            16 => Self::Contains,
            17 => Self::GpLink,
            18 => Self::ReadLAPSPassword,
            19 => Self::SyncLAPSPassword,
            20 => Self::AddAllowedToAct,
            21 => Self::AddKeyCredentialLink,
            22 => Self::DumpSMSAPassword,
            23 => Self::SQLAdmin,
            24 => Self::Enroll,
            25 => Self::AutoEnroll,
            26 => Self::ManageCA,
            27 => Self::ManageCertificates,
            28 => Self::ESC1,
            29 => Self::ESC2,
            30 => Self::ESC3,
            31 => Self::ESC4,
            32 => Self::ESC5,
            33 => Self::ESC6,
            34 => Self::ESC7,
            35 => Self::ESC8,
            36 => Self::ESC9,
            37 => Self::ESC10,
            38 => Self::ESC11,
            39 => Self::AzureMemberOf,
            40 => Self::AzureAddMembers,
            41 => Self::AzureAdmin,
            42 => Self::AzureOwner,
            43 => Self::AzureContributor,
            44 => Self::AllExtendedRights,
            45 => Self::GetChanges,
            46 => Self::GetChangesAll,
            47 => Self::GetChangesInFilteredSet,
            48 => Self::HasSIDHistory,
            49 => Self::SameForestTrust,
            50 => Self::CrossForestTrust,
            51 => Self::TrustedBy,
            52 => Self::OwnsLimitedRights,
            53 => Self::AddSelf,
            54 => Self::ReadGMSAPassword,
            55 => Self::WriteSPN,
            56 => Self::MemberOfLocalGroup,
            57 => Self::LocalToComputer,
            58 => Self::ClaimSpecialIdentity,
            59 => Self::WriteAccountRestrictions,
            60 => Self::WriteOwnerRaw,
            61 => Self::WriteGPLink,
            62 => Self::ADCSESC10a,
            63 => Self::ADCSESC10b,
            64 => Self::GoldenCert,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for EdgeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EdgeKind {
    type Err = ParseKindError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let kind = Self::from_right_name(value);
        if kind == Self::Unknown && !value.eq_ignore_ascii_case("unknown") && value != "*" {
            Err(ParseKindError::edge(value))
        } else {
            Ok(kind)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NodeFlags(pub u32);

impl NodeFlags {
    pub const ENABLED: u32 = 1 << 0;
    pub const OWNED: u32 = 1 << 1;
    pub const HIGH_VALUE: u32 = 1 << 2;
    pub const TIER_ZERO: u32 = 1 << 3;
    pub const DELETED: u32 = 1 << 4;
    pub const ACL_PROTECTED: u32 = 1 << 5;
    pub const DOMAIN_CONTROLLER: u32 = 1 << 6;
    pub const KERBEROASTABLE: u32 = 1 << 7;
    pub const ASREP_ROASTABLE: u32 = 1 << 8;
    pub const LAPS: u32 = 1 << 9;

    pub fn set(&mut self, bit: u32, enabled: bool) {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }

    pub fn contains(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EdgeFlags(pub u32);

impl EdgeFlags {
    pub const INHERITED: u32 = 1 << 0;
    pub const UNRESOLVED: u32 = 1 << 1;

    pub fn set(&mut self, bit: u32, enabled: bool) {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }

    pub fn contains(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum PropertyValue {
    String(StringId),
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub id: NodeId,
    pub kind: NodeKind,
    pub primary_name: StringId,
    pub object_id: Option<StringId>,
    pub sid: Option<StringId>,
    pub distinguished_name: Option<StringId>,
    pub flags: NodeFlags,
    pub first_prop_offset: u32,
    pub prop_count: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRecord {
    pub id: EdgeId,
    pub src: NodeId,
    pub dst: NodeId,
    pub kind: EdgeKind,
    pub flags: EdgeFlags,
    pub first_prop_offset: u32,
    pub prop_count: u16,
}

pub fn normalize_identity(value: &str) -> String {
    value.trim().to_ascii_uppercase()
}

fn normalize_kind_token(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_uppercase)
        .collect()
}

pub fn is_sid(value: &str) -> bool {
    let value = value.trim();
    value.starts_with("S-") || value.starts_with("s-")
}

pub fn is_tier_zero_name(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    upper.contains("DOMAIN ADMINS")
        || upper.contains("ENTERPRISE ADMINS")
        || upper.contains("DOMAIN CONTROLLERS")
        || upper.contains("ADMINISTRATORS@")
        || upper.contains("ACCOUNT OPERATORS@")
        || upper.contains("SERVER OPERATORS@")
        || upper.contains("BACKUP OPERATORS@")
        || upper.contains("PRINT OPERATORS@")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_sharphound_node_types() {
        assert_eq!(NodeKind::from_sharphound_type("users"), NodeKind::User);
        assert_eq!(NodeKind::from_sharphound_type("GPO"), NodeKind::GPO);
        assert_eq!(
            NodeKind::from_sharphound_type("Certificate Templates"),
            NodeKind::CertTemplate
        );
        assert_eq!(
            NodeKind::from_sharphound_type("Azure Service Principals"),
            NodeKind::AzureServicePrincipal
        );
        assert_eq!(
            NodeKind::from_sharphound_type("AZRoles"),
            NodeKind::AzureRole
        );
        assert_eq!(
            NodeKind::from_sharphound_type("nonsense"),
            NodeKind::Unknown
        );
    }

    #[test]
    fn maps_acl_right_names() {
        assert_eq!(
            EdgeKind::from_right_name("GenericAll"),
            EdgeKind::GenericAll
        );
        assert_eq!(
            EdgeKind::from_right_name("GetChangesInFilteredSet"),
            EdgeKind::GetChangesInFilteredSet
        );
        assert_eq!(EdgeKind::from_right_name("AddSelf"), EdgeKind::AddSelf);
        assert_eq!(
            EdgeKind::from_right_name("ReadGMSAPassword"),
            EdgeKind::ReadGMSAPassword
        );
        assert_eq!(EdgeKind::from_right_name("WriteSPN"), EdgeKind::WriteSPN);
        assert_eq!(
            EdgeKind::from_right_name("MemberOfLocalGroup"),
            EdgeKind::MemberOfLocalGroup
        );
        assert_eq!(
            EdgeKind::from_right_name("WriteAccountRestrictions"),
            EdgeKind::WriteAccountRestrictions
        );
        assert_eq!(
            EdgeKind::from_right_name("WriteOwnerRaw"),
            EdgeKind::WriteOwnerRaw
        );
        assert_eq!(
            EdgeKind::from_right_name("WriteGPLink"),
            EdgeKind::WriteGPLink
        );
        assert_eq!(
            EdgeKind::from_right_name("ADCSESC10a"),
            EdgeKind::ADCSESC10a
        );
        assert_eq!(
            EdgeKind::from_right_name("ADCSESC10b"),
            EdgeKind::ADCSESC10b
        );
        assert_eq!(
            EdgeKind::from_right_name("GoldenCert"),
            EdgeKind::GoldenCert
        );
        assert_eq!(EdgeKind::from_right_name("bad-right"), EdgeKind::Unknown);
    }

    #[test]
    fn edge_kind_cache_ids_round_trip() {
        for kind in [
            EdgeKind::ADCSESC10a,
            EdgeKind::ADCSESC10b,
            EdgeKind::GoldenCert,
        ] {
            assert_eq!(EdgeKind::from_u16(kind.to_u16()), kind);
        }
    }

    #[test]
    fn detects_tier_zero_names() {
        assert!(is_tier_zero_name("DOMAIN ADMINS@CORP.LOCAL"));
        assert!(!is_tier_zero_name("Helpdesk@CORP.LOCAL"));
    }
}
