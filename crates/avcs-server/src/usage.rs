//! How much of a repository each member takes up, of what a reduction has to hold at once.
//!
//! Everything here is a sum over what is stored, and does not depend on the order in which that
//! came or is read. So a server that starts again finds the same.

use std::collections::{BTreeMap, HashMap, HashSet};

use avcs_core::identity::PublicKey;
use avcs_core::{Value, canonicalize, sha256_hex};

use crate::limits::{
    MEMBER_BYTES, MEMBER_DEPS, MEMBER_OPERATIONS, OPERATION_DEP_BYTES, OPERATION_DEPS,
};
use crate::members::{Members, signature};

/// The types of object that count for whoever signed them. An intent counts for everybody who
/// signed an operation that names it: it says itself who made it, but nobody vouches for that.
pub(crate) const COUNTED: [&str; 6] = [
    "operation",
    "evidence",
    "decision",
    "approval",
    "promotion",
    "override",
];

/// The length of the oid of an operation.
const DEP_LENGTH: usize = "operation_".len() + 32;

/// A digest of a text, short enough to keep many.
type Digest = u128;

fn digest(text: &str) -> Digest {
    let hex = sha256_hex(text);
    u128::from_str_radix(&hex[..32], 16).expect("a digest is hex")
}

/// The operations that one was built on.
struct Deps {
    digest: Digest,
    count: u64,
    bytes: u64,
}

impl Deps {
    fn of(operation: &Value) -> Option<Self> {
        let Some(Value::Arr(deps)) = operation.get("causalDeps") else {
            return None;
        };
        let (mut count, mut bytes, mut text) = (0, 0, String::new());
        for dep in deps.iter().filter_map(Value::as_str) {
            count += 1;
            // The text is held twice.
            bytes += OPERATION_DEP_BYTES + 2 * dep.len().saturating_sub(DEP_LENGTH) as u64;
            text.push_str(&format!("{}:{dep}", dep.len()));
        }
        (count > 0).then(|| Self {
            digest: digest(&text),
            count,
            bytes,
        })
    }
}

/// What an object adds.
pub(crate) enum Entry {
    Signed(Box<Signed>),
    Intent { digest: Digest, bytes: u64 },
}

/// What a member signed.
pub(crate) struct Signed {
    actor: String,
    key: PublicKey,
    /// Without the operations that it was built on.
    bytes: u64,
    is_operation: bool,
    deps: Option<Deps>,
    intent: Option<Digest>,
}

impl Entry {
    /// `None` for an object that counts for nobody.
    pub fn of(members: &Members, oid: &str, object: &Value) -> Option<Self> {
        let kind = object.str_field("type")?;
        if kind == "intent" {
            return Some(Self::Intent {
                digest: digest(oid),
                bytes: memory(object),
            });
        }
        let (actor, key) = signer(members, kind, object)?;
        let is_operation = kind == "operation";
        let of_operation = is_operation.then_some(object);
        let intent = of_operation.and_then(|o| o.str_field("intentOid"));
        Some(Self::Signed(Box::new(Signed {
            actor: actor.to_owned(),
            key,
            bytes: memory(object),
            is_operation,
            deps: of_operation.and_then(Deps::of),
            intent: intent.map(digest),
        })))
    }
}

/// Whether an operation names more others than one may.
pub(crate) fn is_overlong(object: &Value) -> bool {
    let deps = object.get("causalDeps");
    object.str_field("type") == Some("operation")
        && matches!(deps, Some(Value::Arr(deps)) if deps.len() > OPERATION_DEPS)
}

/// The member for whom an object of type `kind` counts, and the key it is signed with.
pub(crate) fn signer<'a>(
    members: &Members,
    kind: &str,
    object: &'a Value,
) -> Option<(&'a str, PublicKey)> {
    let id = |field| object.get(field).and_then(|a| a.str_field("id"));
    let actor = match kind {
        "operation" => id("actor"),
        "evidence" => id("producedBy"),
        "decision" => id("decidedBy"),
        "approval" | "promotion" | "override" => object.str_field("by"),
        _ => None,
    }?;
    let (oid, sig) = signature(kind, object)?;
    let mut keys = members.keys(actor).into_iter();
    Some((actor, keys.find(|key| key.verify(&oid, sig))?))
}

/// About how many bytes an object takes in memory, and those of its text. What an operation was
/// built on is counted apart, and the claimed oid is not stored.
pub(crate) fn memory(object: &Value) -> u64 {
    let is_operation = object.str_field("type") == Some("operation");
    let is_apart = |name: &str| name == "oid" || (is_operation && name == "causalDeps");
    let rest = object.as_obj().map(|fields| {
        let fields = fields.iter().filter(|(name, _)| !is_apart(name));
        Value::Obj(fields.map(|(k, v)| (k.clone(), v.clone())).collect())
    });
    let object = rest.as_ref().unwrap_or(object);
    let text = canonicalize(object).map_or(0, |text| text.len());
    (object.weight() + text) as u64
}

/// What was signed with one key.
#[derive(Debug, Default, Clone, PartialEq)]
struct Share {
    actor: String,
    bytes: u64,
    operations: u64,
    /// How many operations its operations name, counting each time.
    deps: u64,
    /// How many of its operations were built on the same ones, for each such list.
    lists: HashMap<Digest, u32>,
    /// How many of its operations name an intent, for each intent.
    intents: HashMap<Digest, u32>,
}

/// Count one more. Tells whether it is the first.
fn enter(counts: &mut HashMap<Digest, u32>, digest: Digest) -> bool {
    let count = counts.entry(digest).or_default();
    *count += 1;
    *count == 1
}

/// Count one less. Tells whether it was the last.
fn leave(counts: &mut HashMap<Digest, u32>, digest: Digest) -> bool {
    let Some(count) = counts.get_mut(&digest) else {
        return false;
    };
    *count -= 1;
    let is_last = *count == 0;
    if is_last {
        counts.remove(&digest);
    }
    is_last
}

/// How far what is stored is counted.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
enum Progress {
    /// Not at all, nor what comes in.
    #[default]
    None,
    /// What was there is being counted, and what comes in is.
    Counting,
    /// All of it but what the disk did not give.
    Done,
}

/// Why something is not taken.
#[derive(Debug, PartialEq)]
pub(crate) struct Full {
    /// The name of the limit.
    pub limit: &'static str,
    pub max: u64,
    /// Who has no more room, and how much they have. Only the first time.
    pub news: Option<(String, u64)>,
}

/// What the members of a repository take up.
#[derive(Debug, Default)]
pub(crate) struct Usage {
    by: HashMap<PublicKey, Share>,
    /// The size of each intent that is stored.
    intents: HashMap<Digest, u64>,
    progress: Progress,
    /// What came in since the count began, until it is complete.
    fresh: HashSet<String>,
    /// Of what was there at the start, what the disk did not give. It is tried again.
    unread: Vec<String>,
    /// The keys that the log named because they have no more room, by the limit.
    told: HashSet<(PublicKey, &'static str)>,
}

impl Usage {
    /// Nothing is stored that would have to be counted.
    pub fn nothing_there(&mut self) {
        self.progress = Progress::Done;
    }

    /// Whether all is counted that the disk gave.
    pub fn is_counted(&self) -> bool {
        self.progress == Progress::Done
    }

    /// Whether everything is counted.
    pub fn is_complete(&self) -> bool {
        self.progress == Progress::Done && self.unread.is_empty()
    }

    /// Begin to count, or go on with it. What comes in is added from now on. Returns what is left
    /// from the last time, or `None` if that is everything.
    pub fn begin(&mut self) -> Option<Vec<String>> {
        match self.progress {
            Progress::Done => Some(std::mem::take(&mut self.unread)),
            _ => {
                *self = Self {
                    progress: Progress::Counting,
                    ..Self::default()
                };
                None
            }
        }
    }

    /// All was counted that was there but `unread`.
    pub fn end(&mut self, unread: Vec<String>) {
        self.progress = Progress::Done;
        if unread.is_empty() {
            self.fresh = HashSet::new();
        }
        self.unread = unread;
    }

    /// Count something that was there, unless it came in meanwhile.
    pub fn found(&mut self, oid: &str, entry: &Entry) {
        if !self.fresh.contains(oid) {
            self.enter(entry);
        }
    }

    /// Count something that is about to be stored, if there is room for it.
    pub fn take(&mut self, members: &Members, oid: &str, entry: &Entry) -> Result<(), Full> {
        if self.progress == Progress::None {
            return Ok(());
        }
        if self.progress == Progress::Done {
            self.has_room(members, entry)?;
        }
        if !self.is_complete() {
            self.fresh.insert(oid.to_owned());
        }
        self.enter(entry);
        Ok(())
    }

    /// Undo [`take`](Self::take), as it was not stored.
    pub fn give_back(&mut self, oid: &str, entry: &Entry) {
        if self.progress == Progress::None {
            return;
        }
        self.fresh.remove(oid);
        match entry {
            Entry::Signed(signed) => {
                let Some(share) = self.by.get_mut(&signed.key) else {
                    return;
                };
                share.bytes -= signed.bytes;
                share.operations -= u64::from(signed.is_operation);
                if let Some(deps) = &signed.deps {
                    share.deps -= deps.count;
                    if leave(&mut share.lists, deps.digest) {
                        share.bytes -= deps.bytes;
                    }
                }
                if let Some(intent) = signed.intent
                    && leave(&mut share.intents, intent)
                {
                    share.bytes -= self.intents.get(&intent).copied().unwrap_or(0);
                }
            }
            Entry::Intent { digest, .. } => {
                if let Some(bytes) = self.intents.remove(digest) {
                    for share in self.by.values_mut() {
                        if share.intents.contains_key(digest) {
                            share.bytes -= bytes;
                        }
                    }
                }
            }
        }
    }

    fn enter(&mut self, entry: &Entry) {
        match entry {
            Entry::Signed(signed) => {
                let share = self.by.entry(signed.key).or_default();
                if share.actor.is_empty() {
                    share.actor.clone_from(&signed.actor);
                }
                share.bytes += signed.bytes;
                share.operations += u64::from(signed.is_operation);
                if let Some(deps) = &signed.deps {
                    share.deps += deps.count;
                    if enter(&mut share.lists, deps.digest) {
                        share.bytes += deps.bytes;
                    }
                }
                if let Some(intent) = signed.intent
                    && enter(&mut share.intents, intent)
                {
                    share.bytes += self.intents.get(&intent).copied().unwrap_or(0);
                }
            }
            Entry::Intent { digest, bytes } => {
                if self.intents.insert(*digest, *bytes).is_none() {
                    for share in self.by.values_mut() {
                        if share.intents.contains_key(digest) {
                            share.bytes += bytes;
                        }
                    }
                }
            }
        }
    }

    fn has_room(&mut self, members: &Members, entry: &Entry) -> Result<(), Full> {
        match entry {
            Entry::Signed(signed) => {
                let operations = u64::from(signed.is_operation);
                let (mut bytes, mut deps) = (signed.bytes, 0);
                let share = self.by.get(&signed.key);
                if let Some(list) = &signed.deps {
                    deps = list.count;
                    if share.is_none_or(|s| !s.lists.contains_key(&list.digest)) {
                        bytes += list.bytes;
                    }
                }
                if let Some(intent) = &signed.intent
                    && share.is_none_or(|s| !s.intents.contains_key(intent))
                {
                    bytes += self.intents.get(intent).copied().unwrap_or(0);
                }
                let who = (signed.actor.as_str(), signed.key);
                let room = [
                    ("memberBytes", MEMBER_BYTES, bytes),
                    ("memberOperations", MEMBER_OPERATIONS, operations),
                    ("memberOperationDeps", MEMBER_DEPS, deps),
                ];
                self.fits(members, who, room[0], |s| s.bytes)?;
                self.fits(members, who, room[1], |s| s.operations)?;
                self.fits(members, who, room[2], |s| s.deps)?;
                Ok(())
            }
            Entry::Intent { digest, bytes } => {
                if self.intents.contains_key(digest) {
                    return Ok(());
                }
                let naming = self.by.iter();
                let naming = naming.filter(|(_, s)| s.intents.contains_key(digest));
                let naming: Vec<_> = naming.map(|(key, s)| (s.actor.as_str(), *key)).collect();
                // One whose key was revoked does not count.
                let counting = naming.iter().copied();
                let counting = counting.filter(|(actor, key)| members.keys(actor).contains(key));
                // Each member once, whichever of their keys they used.
                let counting: BTreeMap<_, _> = counting.collect();
                let mut full = Vec::new();
                for (actor, key) in counting {
                    let keys = members.keys(actor);
                    let times = naming.iter().filter(|(_, k)| keys.contains(k)).count();
                    let more = bytes * times as u64;
                    match self.over(members, actor, (MEMBER_BYTES, more), |s| s.bytes) {
                        Some(sum) => full.push((actor.to_owned(), key, sum)),
                        // Room with one of them is enough.
                        None => return Ok(()),
                    }
                }
                if full.is_empty() {
                    return Ok(());
                }
                Err(self.full(("memberBytes", MEMBER_BYTES), full))
            }
        }
    }

    /// Whether a member may have so much `more`.
    fn fits(
        &mut self,
        members: &Members,
        (actor, key): (&str, PublicKey),
        (limit, max, more): (&'static str, u64, u64),
        of: impl Fn(&Share) -> u64,
    ) -> Result<(), Full> {
        match self.over(members, actor, (max, more), of) {
            Some(sum) => Err(self.full((limit, max), vec![(actor.to_owned(), key, sum)])),
            None => Ok(()),
        }
    }

    /// How much a member has, if so much `more` is over the limit. One with several keys has no
    /// more room than others.
    fn over(
        &self,
        members: &Members,
        actor: &str,
        (max, more): (u64, u64),
        of: impl Fn(&Share) -> u64,
    ) -> Option<u64> {
        let keys: HashSet<_> = members.keys(actor).into_iter().collect();
        let sum = keys.iter().filter_map(|k| self.by.get(k)).map(of).sum();
        (more > 0 && sum + more > max).then_some(sum)
    }

    /// Something is refused, as none of `who` has room for it.
    fn full(
        &mut self,
        (limit, max): (&'static str, u64),
        who: Vec<(String, PublicKey, u64)>,
    ) -> Full {
        let mut who = who.into_iter();
        let news = who.find(|(_, key, _)| self.told.insert((*key, limit)));
        let news = news.map(|(actor, _, sum)| (actor, sum));
        Full { limit, max, news }
    }

    #[cfg(test)]
    pub fn recount(&mut self) {
        *self = Self::default();
    }

    /// Bytes, operations, and the operations these name.
    #[cfg(test)]
    pub fn of(&self, key: &PublicKey) -> [u64; 3] {
        let share = self.by.get(key);
        share.map_or([0; 3], |s| [s.bytes, s.operations, s.deps])
    }

    #[cfg(test)]
    pub fn add(&mut self, actor: &str, key: PublicKey, [bytes, operations, deps]: [u64; 3]) {
        let share = self.by.entry(key).or_default();
        share.actor = actor.to_owned();
        share.bytes += bytes;
        share.operations += operations;
        share.deps += deps;
    }

    #[cfg(test)]
    pub fn give_room(&mut self, key: &PublicKey, bytes: u64) {
        self.by.get_mut(key).unwrap().bytes -= bytes;
    }

    /// How many operations each member signed with each key that counts, the most first.
    pub fn operations(&self, members: &Members) -> Vec<(&str, PublicKey, u64)> {
        let shares = self.by.iter().filter(|(_, s)| s.operations > 0);
        let shares = shares.map(|(key, s)| (s.actor.as_str(), *key, s.operations));
        let mut shares: Vec<_> = shares
            .filter(|(actor, key, _)| members.keys(actor).contains(key))
            .collect();
        shares.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(b.0)));
        shares
    }
}
