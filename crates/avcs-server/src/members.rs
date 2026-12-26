//! Who is a member of a repository, and what they may do.
//!
//! Only memberships that a configured root key signed count. A signed revocation ends its key
//! for good, whatever the order of the records, as in `avcs_store::membership`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::sync::Arc;

use avcs_core::identity::PublicKey;
use avcs_core::{Value, compute_oid, sha256_hex};
use avcs_store::{ObjectStore, StoreError};

use crate::errors::Failure;
use crate::json_bytes;
use crate::limits::ACTOR_ID_BYTES;
use crate::refs;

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

/// What a person decided about the memberships that another program left in a repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decided {
    /// Revocations without the signature of a root that are not genuine.
    pub ignored: BTreeSet<String>,
    /// Memberships that count, though the other program went by another one.
    pub counted: BTreeSet<String>,
}

/// A revocation that no root key signed, of a key that counts otherwise.
#[derive(Debug, Clone)]
struct Doubt {
    oid: String,
    actor: String,
    key: PublicKey,
    /// The role it names, which nobody vouches for.
    role: Option<Role>,
}

/// A membership that a person has to decide about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The membership.
    pub oid: String,
    actor: String,
    asks: Asks,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Asks {
    /// Whether it counts, with the role that it gives.
    Grant(Role),
    /// Whether it is genuine.
    Revocation {
        /// The role it names, which nobody vouches for.
        role: Option<Role>,
        /// Whether the ref of the actor points at it.
        named: bool,
    },
}

impl fmt::Display for Question {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { oid, actor, asks } = self;
        let actor = crate::shown(actor);
        match asks {
            Asks::Grant(role) => write!(
                f,
                "{oid} gives {actor} the role {role:?}, which goes beyond the ref member:<actor>"
            ),
            Asks::Revocation { role, named } => {
                let not = if *named { "" } else { "not " };
                write!(
                    f,
                    "{oid} revokes a key of {actor} without the signature of a root; the ref \
                     member:<actor> does {not}point at it; "
                )?;
                match role {
                    Some(role) => write!(f, "it names the role {role:?}, which is not signed"),
                    None => write!(f, "it names no role"),
                }
            }
        }
    }
}

/// The memberships of a repository, checked against the root keys.
#[derive(Debug, Clone, Default)]
pub struct Members {
    /// All memberships, whether or not they count, in order.
    pub oids: Vec<String>,
    /// The same for the same [`oids`](Self::oids) only.
    pub digest: String,
    grants: BTreeMap<String, Vec<Grant>>,
    /// A revocation of each actor who has one.
    revocations: BTreeMap<String, String>,
    /// All revocations, in order.
    pub revoked: Vec<String>,
    /// The keys that a root revoked.
    ended: HashSet<PublicKey>,
    /// Memberships and revocations that no root key signed, or that name no usable key. They have
    /// no effect; after a change of root keys, the revocations have to be signed again.
    pub unverified: Vec<String>,
    /// The revocations among the [unverified](Self::unverified).
    unsigned: HashSet<String>,
    /// Those of them whose key would count otherwise and that nobody [decided](Decided) about.
    /// Such a key does not count.
    doubts: Vec<Doubt>,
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

/// Whether the name of an actor takes more bytes in JSON than that of a new member may.
fn is_long_name(name: &str) -> bool {
    name.chars().map(json_bytes).sum::<usize>() > ACTOR_ID_BYTES
}

/// Why nobody may become a member by the name in `membership`: the status and the reason.
/// Revocations may have any name, so that whoever has one can be revoked.
pub(crate) fn refused_name(membership: &Value) -> Option<(u16, String)> {
    let is_grant = membership.str_field("type") == Some("membership") && !is_revocation(membership);
    let name = membership.str_field("actorId").filter(|_| is_grant)?;
    if name.contains(char::is_control) {
        return Some((400, "an actorId has no control characters".into()));
    }
    is_long_name(name).then(|| (413, format!("actorIdBytes exceeds {ACTOR_ID_BYTES}")))
}

/// The names of members and of authors of operations in `store` that no new member could have, each
/// with an object that has it.
pub(crate) fn unusual_names(store: &ObjectStore) -> Result<BTreeMap<String, String>, StoreError> {
    let mut found = BTreeMap::new();
    for kind in ["membership", "operation"] {
        for oid in store.list_oids(Some(kind))? {
            let object = match store.get(&oid) {
                Err(StoreError::Corrupt { .. }) if store.unread(&oid)?.is_some() => continue,
                object => object?,
            };
            let name = match kind {
                "membership" => object.str_field("actorId"),
                _ => object.get("actor").and_then(|a| a.str_field("id")),
            };
            let is_unusual = |n: &&str| n.contains(char::is_control) || is_long_name(n);
            if let Some(name) = name.filter(is_unusual).filter(|n| !found.contains_key(*n)) {
                found.insert(name.to_owned(), oid);
            }
        }
    }
    Ok(found)
}

impl Members {
    /// Read the memberships in `store`. One that cannot be read is an error: it might be a
    /// revocation. This does not go for one that the store does not read though it is undamaged:
    /// only if a root signed it could it count, and then the check at the start fails.
    pub fn load(
        store: &ObjectStore,
        roots: &[PublicKey],
        decided: &Decided,
    ) -> Result<Self, StoreError> {
        Self::load_with(store, roots, decided, &[], |_| false)
    }

    /// Like [`load`](Self::load) once `more`, memberships that a root signed, are stored, and the
    /// copies are read that a root signed: `endorsed` tells of which there is one.
    pub fn load_with(
        store: &ObjectStore,
        roots: &[PublicKey],
        decided: &Decided,
        more: &[Value],
        endorsed: impl Fn(&str) -> bool,
    ) -> Result<Self, StoreError> {
        let mut members = Self::default();
        let more = more
            .iter()
            .filter_map(|m| Some((signature("membership", m)?.0, m)));
        let more: HashMap<String, &Value> = more.collect();
        let mut revoked = HashSet::new();
        let mut said = Vec::new();
        let mut oids = store.list_oids(Some("membership"))?;
        oids.extend(more.keys().cloned());
        oids.sort();
        oids.dedup();
        members.oids.clone_from(&oids);
        members.digest = sha256_hex(oids.join(" "));
        for oid in oids {
            let m = match (more.get(&oid), store.get(&oid)) {
                (Some(m), _) => (*m).clone(),
                (_, Err(StoreError::Corrupt { .. })) if store.unread(&oid)?.is_some() => {
                    members.unverified.push(oid);
                    continue;
                }
                (_, m) => m?,
            };
            let signed = signature("membership", &m).is_some_and(|(content, _)| content == oid);
            let signed = signed && is_endorsed(roots, &m) || endorsed(&oid);
            if !(signed && is_usable(&m)) {
                if is_revocation(&m) {
                    let pem = m.str_field("publicKey").unwrap_or_default();
                    let actor = m.str_field("actorId").unwrap_or_default().to_owned();
                    let key =
                        PublicKey::from_peer_pem(pem).filter(|_| !decided.ignored.contains(&oid));
                    said.extend(key.map(|key| Doubt {
                        oid: oid.clone(),
                        actor,
                        key,
                        role: m.str_field("role").map(Role::from),
                    }));
                    members.unsigned.insert(oid.clone());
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
        said.retain(|doubt| counting.contains(&doubt.key));
        members.doubts = said;
        members.ended = revoked;
        Ok(members)
    }

    /// Whether `oid` is a revocation that no root key signed.
    pub fn is_unsigned_revocation(&self, oid: &str) -> bool {
        self.unsigned.contains(oid)
    }

    /// Whether `oid` gives a role to a key that no root revoked.
    pub fn is_grant(&self, oid: &str) -> bool {
        self.grants.values().flatten().any(|g| g.oid == oid)
    }

    /// The memberships that a person has to decide about before this server may go by them.
    ///
    /// The reference implementation goes by the membership that the ref `member:<actor>` points at,
    /// and by none if that is a revocation. So in a repository that was not
    /// `taken_over` yet, these are all memberships that give more than that one, and the revocations
    /// that no root signed. Later an actor may have several keys. But this server points no ref at
    /// a revocation that no root signed, so if one does, another program was there, and all
    /// memberships of the actor are open again, whether or not the revocation is genuine.
    pub fn questions(
        &self,
        store: &ObjectStore,
        decided: &Decided,
        taken_over: bool,
    ) -> Result<Vec<Question>, StoreError> {
        let mut questions = Vec::new();
        for doubt in &self.doubts {
            let Doubt { oid, actor, .. } = doubt;
            questions.push(Question {
                asks: Asks::Revocation {
                    role: doubt.role,
                    named: refs::read(store, &ref_of(actor))?.as_ref() == Some(oid),
                },
                oid: oid.clone(),
                actor: actor.clone(),
            });
        }
        for (actor, grants) in &self.grants {
            let named = refs::read(store, &ref_of(actor))?;
            let is_unsigned = |oid: &String| self.is_unsigned_revocation(oid);
            if taken_over && !named.as_ref().is_some_and(is_unsigned) {
                continue;
            }
            let known = match named {
                Some(oid) => known_by_ref(store, &oid, actor)?,
                None => None,
            };
            let goes_beyond = |g: &&Grant| {
                !decided.counted.contains(&g.oid)
                    && known.is_none_or(|(key, role)| g.key != key || g.role > role)
            };
            questions.extend(grants.iter().filter(goes_beyond).map(|g| Question {
                oid: g.oid.clone(),
                actor: actor.clone(),
                asks: Asks::Grant(g.role),
            }));
        }
        Ok(questions)
    }

    /// The memberships of `actor` that count.
    fn counting(&self, actor: &str) -> impl Iterator<Item = &Grant> {
        let grants = self.grants.get(actor).into_iter().flatten();
        grants.filter(|g| !self.doubts.iter().any(|doubt| doubt.key == g.key))
    }

    /// The keys that count for `actor`.
    pub fn keys(&self, actor: &str) -> Vec<PublicKey> {
        self.counting(actor).map(|g| g.key).collect()
    }

    /// The highest role of `actor` that goes with a key for which `signed` holds.
    pub fn role(&self, actor: &str, signed: impl Fn(&PublicKey) -> bool) -> Option<Role> {
        let grants = self.counting(actor);
        grants.filter(|g| signed(&g.key)).map(|g| g.role).max()
    }

    /// Whether `signed` holds for a key of `actor` that goes with the role `least` or a higher one.
    /// It is asked about no other keys.
    pub fn signed(&self, actor: &str, least: Role, signed: impl Fn(&PublicKey) -> bool) -> bool {
        self.counting(actor)
            .any(|g| g.role >= least && signed(&g.key))
    }

    /// What the ref `member:<actor>` of each actor has to point at: the membership with the highest
    /// role, or a revocation if none is left. Not every such ref is kept.
    pub fn refs(&self) -> BTreeMap<&str, (String, &str)> {
        let revoked = self.revocations.iter().map(|(a, oid)| (a, oid.as_str()));
        let granted = self.grants.keys().filter_map(|actor| {
            let best = self.counting(actor).max_by_key(|g| (g.role, &g.oid))?;
            Some((actor, best.oid.as_str()))
        });
        revoked
            .chain(granted)
            .map(|(actor, oid)| (actor.as_str(), (ref_of(actor), oid)))
            .collect()
    }

    /// For the log: which of the actors that `is_meant` have no ref, because of their name.
    pub(crate) fn without_ref(&self, is_meant: impl Fn(&str) -> bool) -> Vec<String> {
        let refs = self.refs().into_iter();
        refs.filter(|(actor, (name, _))| !refs::is_kept(name) && is_meant(actor))
            .map(|(actor, (_, oid))| {
                let (start, bytes) = (crate::shown(actor), actor.len());
                format!("no ref is kept for the name {start} of {bytes} bytes. {oid} counts all the same")
            })
            .collect()
    }
}

fn ref_of(actor: &str) -> String {
    format!("member:{actor}")
}

/// The key and the role that the reference implementation knows `actor` by if their ref points at
/// `oid`. `None` if it knows them by none, as after a revocation. What a revocation names may never
/// have been so, and says nothing about the memberships that are left.
fn known_by_ref(
    store: &ObjectStore,
    oid: &str,
    actor: &str,
) -> Result<Option<(PublicKey, Role)>, StoreError> {
    let m = match store.get(oid) {
        Err(StoreError::NotFound(_) | StoreError::InvalidOid(_)) => return Ok(None),
        Err(StoreError::Corrupt { .. }) if store.unread(oid)?.is_some() => return Ok(None),
        m => m?,
    };
    let is_active = m
        .str_field("status")
        .is_none_or(|status| status == "active");
    if m.str_field("type") != Some("membership")
        || m.str_field("actorId") != Some(actor)
        || !is_active
        || is_revocation(&m)
    {
        return Ok(None);
    }
    let key = PublicKey::from_peer_pem(m.str_field("publicKey").unwrap_or_default());
    let role = m.str_field("role").unwrap_or_default().into();
    Ok(key.map(|key| (key, role)))
}

/// See to it that each of `revocations`, which a root signed when they were read, still is what is
/// read under its oid. A revocation is never deleted.
pub(crate) fn see_to_revocations(
    store: &ObjectStore,
    roots: &[PublicKey],
    revocations: &[String],
) -> Result<(), Failure> {
    for oid in revocations {
        let m = store.get(oid).map_err(Failure::of_memberships)?;
        let is_signed = signature("membership", &m).is_some_and(|(content, _)| content == *oid)
            && is_endorsed(roots, &m);
        if !is_signed {
            return Err(gone(oid));
        }
    }
    Ok(())
}

/// That a membership is not there any more.
pub(crate) fn gone(oid: &str) -> Failure {
    Failure::of_memberships(StoreError::Corrupt {
        oid: oid.to_owned(),
        reason: "it was there before, and is not any more".into(),
    })
}

/// [`Members`], read again when the object log tells of another membership. It does so also when
/// another process stored it.
#[derive(Debug, Default)]
pub struct Watched {
    members: Option<Arc<Members>>,
    /// The revocations that were there when they were read last.
    revoked: Vec<String>,
    /// The revocations that no root signed and that kept a key from counting, with that key.
    doubted: BTreeMap<String, PublicKey>,
    /// The [digest](Members::digest) of those that were read last.
    digest: Option<String>,
    /// How often there were others than before.
    changes: u64,
    /// How much of the object log was seen.
    seen: u64,
}

impl Watched {
    /// Read them from the store the next time in any case.
    pub fn forget(&mut self) {
        self.members = None;
    }

    /// Whether they were read, and nothing says yet that this has to be done again.
    pub fn is_read(&self) -> bool {
        self.members.is_some()
    }

    /// The revocations that were there when the members were read last, in order.
    pub fn revoked(&self) -> &[String] {
        &self.revoked
    }

    /// Something else whenever there are other memberships than before.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// The members as of now. After an error there are none until reading them succeeds. It is one,
    /// too, if a revocation is not there any more. One that no root signed is missed only if its key
    /// counted otherwise, and no root revoked it since.
    pub fn get(
        &mut self,
        store: &ObjectStore,
        roots: &[PublicKey],
        decided: &Decided,
    ) -> Result<Arc<Members>, Failure> {
        let path = store.root().join("objlog");
        let io = |source| {
            Failure::of_memberships(StoreError::Io {
                path: path.clone(),
                source,
            })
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
            None => {
                let members =
                    Members::load(store, roots, decided).map_err(Failure::of_memberships)?;
                // Even if this fails below.
                let doubts = members.doubts.iter();
                self.doubted.extend(doubts.map(|d| (d.oid.clone(), d.key)));
                let is_there = |oid: &&String| members.revoked.binary_search(oid).is_ok();
                if let Some(oid) = self.revoked.iter().find(|oid| !is_there(oid)) {
                    return Err(gone(oid));
                }
                let is_kept = |oid: &str, key| {
                    members.ended.contains(key) || members.is_unsigned_revocation(oid)
                };
                if let Some((oid, _)) = self.doubted.iter().find(|(oid, key)| !is_kept(oid, key)) {
                    return Err(gone(oid));
                }
                self.revoked.clone_from(&members.revoked);
                let old = self.digest.replace(members.digest.clone());
                self.changes += u64::from(old.is_some_and(|old| old != members.digest));
                Arc::new(members)
            }
        };
        self.seen = len;
        self.members = Some(members.clone());
        Ok(members)
    }
}
