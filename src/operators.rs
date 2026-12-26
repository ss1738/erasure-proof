//! Named API operators and the roles that limit what each token can do.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Seal, read and withdraw records.
    App,
    /// Ask for an erasure, or cancel a request.
    Requester,
    /// Approve another operator's request, or cancel it.
    Approver,
    /// Place and release legal holds, and read held records.
    Holds,
    /// Read evidence bundles and certificates.
    Auditor,
    /// Run the deadline sweep, anchoring and keystore reconciliation.
    Scheduler,
}

impl Role {
    pub const ALL: [Role; 6] = [
        Role::App,
        Role::Requester,
        Role::Approver,
        Role::Holds,
        Role::Auditor,
        Role::Scheduler,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Role::App => "app",
            Role::Requester => "requester",
            Role::Approver => "approver",
            Role::Holds => "holds",
            Role::Auditor => "auditor",
            Role::Scheduler => "scheduler",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|role| role.name() == raw)
            .ok_or_else(|| {
                format!("unknown operator role '{raw}'; use one of: {}", role_names(&Self::ALL))
            })
    }
}

pub fn role_names(roles: &[Role]) -> String {
    roles.iter().map(|r| r.name()).collect::<Vec<_>>().join(", ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operator {
    pub name: String,
    /// `None` when the entry named no roles: the token can do everything.
    pub roles: Option<BTreeSet<Role>>,
}

impl Operator {
    pub fn has_any(&self, allowed: &[Role]) -> bool {
        match &self.roles {
            None => true,
            Some(roles) => allowed.iter().any(|role| roles.contains(role)),
        }
    }
}

/// Parse `"alice=requester:tok1,bob=approver+auditor:tok2"` into a map of
/// `blake3(token) -> operator`. An entry without roles, `"carol:tok3"`, is unrestricted.
/// Errors never include the entry itself, which may be a bare token.
pub fn parse_operator_tokens(raw: &str) -> Result<BTreeMap<[u8; 32], Operator>, String> {
    let mut map = BTreeMap::new();
    for (index, entry) in raw.split(',').map(str::trim).filter(|s| !s.is_empty()).enumerate() {
        let number = index + 1;
        let (who, token) = entry
            .split_once(':')
            .ok_or_else(|| format!("operator token entry {number}: expected name:token or name=role:token"))?;
        let (name, roles) = match who.split_once('=') {
            None => (who, None),
            Some((name, roles)) => {
                let roles = roles.split('+').map(|r| Role::parse(r.trim())).collect::<Result<_, _>>()?;
                (name, Some(roles))
            }
        };
        let (name, token) = (name.trim(), token.trim());
        if name.is_empty() || token.is_empty() {
            return Err(format!("operator token entry {number}: empty name or token"));
        }
        let operator = Operator { name: name.to_string(), roles };
        // Two names on one token would let one person act as both.
        if map.insert(*blake3::hash(token.as_bytes()).as_bytes(), operator).is_some() {
            return Err(format!("operator token entry {number}: token is already used by another entry"));
        }
    }
    Ok(map)
}
