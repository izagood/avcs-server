//! Who is a member of a repository, and what they may do.
//!
//! Only memberships that a configured root key signed count. A signed revocation ends its key
//! for good, whatever the order of the records, as in `avcs_store::membership`.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::sync::Arc;

use avcs_core::identity::PublicKey;
use avcs_core::{Value, compute_oid};
use avcs_store::{ObjectStore, StoreError};

/// What a member may do. Each role includes the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Reads. So does a member with a role that this version does not know.
    Reader,
    /// Proposes changes.
    Proposer,
    /// Decides about them.
    Reviewer,
    /// Finalizes.
    Maintainer,
    /// Manages members.
    Admin,
}

impl From<&str> for Role {
    fn from(name: &str) -> Self {
        match name {
            "proposer" => Self::Proposer,
            "reviewer" => Self::Reviewer,
            "maintainer" => Self::Maintainer,
            "admin" => Self::Admin,
            _ => Self::Reader,
        }
    }
}

/// A membership that gives a key a role.
#[derive(Debug, Clone)]
struct Grant {
    role: Role,
    oid: String,
    key: PublicKey,
}

/// The memberships of a repository, checked against the root keys.
#[derive(Debug, Clone, Default)]
pub struct Members {
    grants: BTreeMap<String, Vec<Grant>>,
    /// A revocation of each actor who has one.
    revocations: BTreeMap<String, String>,
    /// All revocations, in order.
    pub revoked: Vec<String>,
    /// Memberships and revocations that no root key signed, or that name no usable key. They have
    /// no effect; after a change of root keys, the revocations have to be signed again.
    pub unverified: Vec<String>,
    /// Those of the [unverified](Self::unverified) that say that a key is revoked which still
    /// counts, as no root key signed them.
    pub doubts: Vec<String>,
    /// How many memberships that a root key signed give a role, also with a key revoked since.
    pub granted: usize,
}

/// The oid of `obj`, an object of type `kind`, by its content, and its signature.
pub fn signature<'a>(kind: &str, obj: &'a Value) -> Option<(String, &'a str)> {
    let sig = obj.get("sig")?.str_field("sig")?;
    Some((compute_oid(kind, obj.as_obj()?).ok()?, sig))
}

/// Whether one of `roots` signed this membership.
pub fn is_endorsed(roots: &[PublicKey], membership: &Value) -> bool {
    signature("membership", membership)
        .is_some_and(|(oid, sig)| roots.iter().any(|root| root.verify(&oid, sig)))
}

/// Whether a membership is one that can have an effect, apart from its signature.
pub fn is_usable(membership: &Value) -> bool {
    let pem = membership.str_field("publicKey").unwrap_or_default();
    membership
        .str_field("actorId")
        .is_some_and(|a| !a.is_empty())
        && match is_revocation(membership) {
            true => PublicKey::from_peer_pem(pem).is_some(),
            false => PublicKey::from_pem(pem).is_ok() && membership.str_field("role").is_some(),
        }
}

pub(crate) fn is_revocation(membership: &Value) -> bool {
    membership
        .get("revokedAt")
        .is_some_and(|t| *t != Value::Null)
}

impl Members {
    /// Read the memberships in `store`. One that cannot be read is an error: it might be a
    /// revocation. This does not go for one that the store does not read though it is undamaged:
    /// only if a root signed it could it count, and then the check at the start fails.
    pub fn load(store: &ObjectStore, roots: &[PublicKey]) -> Result<Self, StoreError> {
        let mut members = Self::default();
        let mut revoked = HashSet::new();
        let mut said = Vec::new();
        let mut oids = store.list_oids(Some("membership"))?;
        oids.sort();
        for oid in oids {
            let m = match store.get(&oid) {
                Err(StoreError::Corrupt { .. }) if store.unread(&oid)?.is_some() => {
                    members.unverified.push(oid);
                    continue;
                }
                m => m?,
            };
            let signed = signature("membership", &m).is_some_and(|(content, _)| content == oid);
            if !(signed && is_endorsed(roots, &m) && is_usable(&m)) {
                if is_revocation(&m) {
                    let pem = m.str_field("publicKey").unwrap_or_default();
                    said.extend(PublicKey::from_peer_pem(pem).map(|key| (key, oid.clone())));
                }
                members.unverified.push(oid);
                continue;
            }
            let pem = m.str_field("publicKey").unwrap_or_default();
            let actor = m.str_field("actorId").unwrap_or_default().to_owned();
            if is_revocation(&m) {
                revoked.extend(PublicKey::from_peer_pem(pem));
                members.revoked.push(oid.clone());
                members.revocations.insert(actor, oid);
            } else if let Ok(key) = PublicKey::from_pem(pem) {
                let role = m.str_field("role").unwrap_or_default().into();
                members.granted += 1;
                let grants = members.grants.entry(actor).or_default();
                grants.push(Grant { role, oid, key });
            }
        }
        for grants in members.grants.values_mut() {
            grants.retain(|g| !revoked.contains(&g.key));
        }
        let counting: HashSet<_> = members.grants.values().flatten().map(|g| g.key).collect();
        said.retain(|(key, _)| counting.contains(key));
        members.doubts = said.into_iter().map(|(_, oid)| oid).collect();
        Ok(members)
    }

    /// The highest role of `actor` that goes with a key for which `signed` holds.
    pub fn role(&self, actor: &str, signed: impl Fn(&PublicKey) -> bool) -> Option<Role> {
        let grants = self.grants.get(actor)?.iter();
        grants.filter(|g| signed(&g.key)).map(|g| g.role).max()
    }

    /// What the refs `member:<actor>` have to point at: the membership with the highest role, or
    /// a revocation if none is left.
    pub fn refs(&self) -> BTreeMap<String, &str> {
        let revoked = self.revocations.iter().map(|(a, oid)| (a, oid.as_str()));
        let granted = self.grants.iter().filter_map(|(actor, grants)| {
            let best = grants.iter().max_by_key(|g| (g.role, &g.oid))?;
            Some((actor, best.oid.as_str()))
        });
        revoked
            .chain(granted)
            .map(|(actor, oid)| (format!("member:{actor}"), oid))
            .collect()
    }
}

/// [`Members`], read again when the object log tells of another membership. It does so also when
/// another process stored it.
#[derive(Debug, Default)]
pub struct Watched {
    members: Option<Arc<Members>>,
    /// How much of the object log was seen.
    seen: u64,
}

impl Watched {
    /// The members as of now. After an error there are none until reading them succeeds.
    pub fn get(
        &mut self,
        store: &ObjectStore,
        roots: &[PublicKey],
    ) -> Result<Arc<Members>, StoreError> {
        let path = store.root().join("objlog");
        let io = |source| StoreError::Io {
            path: path.clone(),
            source,
        };
        let (mut len, mut news) = (0, true);
        match File::open(&path) {
            Ok(mut log) => {
                len = log.metadata().map_err(io)?.len();
                // From a little before, as a line may have been cut in two.
                let from = self.seen.saturating_sub(128);
                if len >= self.seen {
                    let mut tail = Vec::new();
                    log.seek(SeekFrom::Start(from)).map_err(io)?;
                    if len > self.seen {
                        log.take(len - from).read_to_end(&mut tail).map_err(io)?;
                    }
                    news = tail.windows(11).any(|w| w == b"membership_");
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        if news {
            self.members = None;
        }
        let members = match self.members.take() {
            Some(members) => members,
            None => Arc::new(Members::load(store, roots)?),
        };
        self.seen = len;
        self.members = Some(members.clone());
        Ok(members)
    }
}
