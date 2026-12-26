//! How much of a repository each member takes up, of what a reduction has to hold at once.
//!
//! Everything here is a sum over what is stored, and does not depend on the order in which that
//! came or is read. So a server that starts again finds the same.

use std::collections::{BTreeMap, HashMap, HashSet};

use avcs_core::identity::PublicKey;
use avcs_core::{Value, sha256_hex};

use crate::limits::{
    CONTENT_BYTES, CONTENT_PART, CONTENT_PART_LEAST, MEMBER_BYTES, MEMBER_DEPS, MEMBER_OPERATIONS,
    OPERATION_DEP_BYTES, OPERATION_DEPS, PATH_BYTES, REFUSED_CONTENT_BYTES, REFUSED_CONTENT_LEAST,
};
use crate::members::{Members, signature};
use crate::repo::is_oid;
use crate::weight::{footprint, footprint_of};

/// The types of object that count for whoever signed them. An intent counts for everybody who
/// signed an operation that names it: it says itself who made it, but nobody vouches for that. So
/// does a content.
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

/// The digest in the oid of a blob. `None` for what is no such oid.
fn blob_digest(oid: &str) -> Option<Digest> {
    let hex = oid.strip_prefix("blob_").filter(|_| is_oid(oid))?;
    u128::from_str_radix(hex, 16).ok()
}

/// The parts of a content: each once, and how often it is in there.
pub(crate) type Parts = Vec<(Digest, u32)>;

/// The parts of contents, as far as they could be read.
pub(crate) type Lists = HashMap<Digest, Option<Parts>>;

/// The parts that a blob says its content has. Empty if it holds the content itself.
pub(crate) fn parts(blob: &Value) -> Parts {
    let Some(Value::Arr(chunks)) = blob.get("chunks") else {
        return Parts::new();
    };
    if !matches!(blob.get("chunked"), Some(Value::Bool(true))) {
        return Parts::new();
    }
    let digests = chunks.iter().filter_map(Value::as_str);
    let mut digests: Vec<_> = digests.filter_map(blob_digest).collect();
    digests.sort_unstable();
    let same = digests.chunk_by(|a, b| a == b);
    same.map(|d| (d[0], d.len() as u32)).collect()
}

/// What `times` parts take that are stored in a blob of so many `bytes`.
fn of_parts(times: u32, bytes: u64) -> u64 {
    u64::from(times) * bytes.max(CONTENT_PART_LEAST)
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
    Intent {
        digest: Digest,
        bytes: u64,
    },
    Blob {
        digest: Digest,
        bytes: u64,
        parts: Parts,
    },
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
    /// The contents it names, each once.
    contents: Vec<Digest>,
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
        if kind == "blob" {
            // What a reduction counts for reading it, and no less than what it keeps of it.
            let data = object.str_field("data").map_or(0, str::len) as u64;
            let rest = (footprint(object) - data).saturating_sub(BLOB_FIELDS);
            return Some(Self::Blob {
                digest: blob_digest(oid)?,
                bytes: (data / 4 * 3 + 3).max(rest),
                parts: parts(object),
            });
        }
        let (actor, key) = signer(members, kind, object)?;
        let is_operation = kind == "operation";
        let of_operation = is_operation.then_some(object);
        let intent = of_operation.and_then(|o| o.str_field("intentOid"));
        let body = of_operation.and_then(|o| o.get("body"));
        let named = ["blobOid", "baseBlobOid"].map(|f| body?.str_field(f).and_then(blob_digest));
        let mut contents: Vec<_> = named.into_iter().flatten().collect();
        contents.dedup();
        Some(Self::Signed(Box::new(Signed {
            actor: actor.to_owned(),
            key,
            bytes: memory(object),
            is_operation,
            deps: of_operation.and_then(Deps::of),
            intent: intent.map(digest),
            contents,
        })))
    }
}

/// Whether an operation names more others than one may.
pub(crate) fn is_overlong(object: &Value) -> bool {
    let deps = object.get("causalDeps");
    object.str_field("type") == Some("operation")
        && matches!(deps, Some(Value::Arr(deps)) if deps.len() > OPERATION_DEPS)
}

/// Whether an operation names a longer path than one may. The target takes the place of a path that
/// is not there, so it counts as one, and for every kind of operation.
pub(crate) fn has_long_path(object: &Value) -> bool {
    let is_long = |of: &str, field| {
        let text = object.get(of).and_then(|o| o.str_field(field));
        text.is_some_and(|text| text.len() > PATH_BYTES)
    };
    object.str_field("type") == Some("operation")
        && (is_long("body", "path") || is_long("body", "fromPath") || is_long("target", "entityId"))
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

/// What a blob may hold besides its data before that counts.
const BLOB_FIELDS: u64 = 4 << 10;
/// What an operation takes besides what it says, and as much for the list of those that it was
/// built on, without the names.
const OPERATION: u64 = 2 * 128;

/// About how many bytes an object takes in memory: no less than a reduction counts for it. What
/// an operation was built on is counted apart, and the claimed oid is not stored.
pub(crate) fn memory(object: &Value) -> u64 {
    let Value::Obj(fields) = object else {
        return footprint(object);
    };
    let all = footprint_of(fields.iter().filter(|(name, _)| *name != "oid"));
    match object.str_field("type") {
        Some("operation") => all + OPERATION - fields.get("causalDeps").map_or(0, footprint),
        _ => all,
    }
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
    /// How many of its operations name a content, for each content.
    contents: HashMap<Digest, u32>,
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

/// How much more contents take, as a part of theirs has so many `bytes` that was not here.
fn of_part(waiting: &Parts, bytes: u64) -> Vec<(Digest, i64)> {
    let more = |times| of_parts(times, bytes) as i64 - of_parts(times, CONTENT_PART) as i64;
    waiting.iter().map(|&(c, times)| (c, more(times))).collect()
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

/// A blob that is stored.
#[derive(Debug, Clone, Copy)]
struct Stored {
    /// What it takes to read it.
    bytes: u32,
    /// How many parts its content has, counting each time.
    parts: u32,
    /// What its content takes at least, however much of it is here: as far as that is known.
    least: u64,
}

/// A content that an operation names.
#[derive(Debug, Clone, Copy)]
struct Content {
    /// About how many bytes it takes: with all its parts, also those that are not here yet. As much
    /// as one part if nothing of it is known.
    bytes: u64,
    /// Whether the blob is stored that it is named by.
    is_here: bool,
}

/// What a content takes, and what that depends on.
struct Sized {
    content: Content,
    /// What it takes at least, whichever of its parts come or are given back.
    least: u64,
    /// The parts that are not here.
    missing: Parts,
    /// The parts that came with this request.
    arrived: Parts,
    /// Whether it stays like that.
    is_final: bool,
}

/// What the members of a repository take up.
#[derive(Debug, Default)]
pub(crate) struct Usage {
    by: HashMap<PublicKey, Share>,
    /// The size of each intent that is stored.
    intents: HashMap<Digest, u64>,
    /// Each blob that is stored.
    blobs: HashMap<Digest, Stored>,
    /// Each content that an operation of a member names.
    contents: HashMap<Digest, Content>,
    /// What contents in parts take of which everything is here.
    whole: HashMap<Digest, u64>,
    /// The contents that lack a part, and how often it is in there, by the part.
    waiting: HashMap<Digest, Parts>,
    /// The same for the blobs that came with the request that is being stored: what waited for them.
    arrived: HashMap<Digest, Parts>,
    /// The parts of the contents among these.
    lists: Lists,
    progress: Progress,
    /// What came in since the count began, until it is complete.
    fresh: HashSet<String>,
    /// Of what was there at the start, what the disk did not give. It is tried again.
    unread: Vec<String>,
    /// The bytes of contents that were looked into for what this request was refused, by the
    /// member who signed it.
    refused: HashMap<String, u64>,
    /// How many members signed operations of this request that name a content.
    signers: u64,
    /// The keys that the log named because they have no more room, by the limit.
    told: HashSet<(PublicKey, &'static str)>,
}

impl Usage {
    /// Nothing is stored that would have to be counted.
    pub fn nothing_there(&mut self) {
        self.progress = Progress::Done;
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
    pub fn found(&mut self, oid: &str, entry: &Entry, lists: &Lists) {
        if !self.fresh.contains(oid) {
            self.enter(entry, lists);
        }
    }

    /// The contents whose parts have to be known to count `entry`, but for those in `lists`.
    pub fn lacks(&self, entry: &Entry, lists: &Lists) -> Vec<Digest> {
        let Entry::Signed(signed) = entry else {
            return Vec::new();
        };
        let lacks = |digest: &Digest| {
            // With more parts than that there is no room for it in any case.
            let max = MEMBER_BYTES / CONTENT_PART_LEAST;
            let stored = self.blobs.get(digest);
            stored.is_some_and(|b| (1..=max).contains(&b.parts.into()))
                && !self.contents.contains_key(digest)
                && !self.whole.contains_key(digest)
                && !self.lists.contains_key(digest)
                && !lists.contains_key(digest)
        };
        let named = signed.contents.iter().copied();
        named.filter(lacks).collect()
    }

    /// What a request is about to [`take`](Self::take), all of it.
    pub fn expect<'a>(&mut self, entries: impl Iterator<Item = &'a Entry>) {
        let signers = entries.filter_map(|entry| match entry {
            Entry::Signed(signed) if !signed.contents.is_empty() => Some(&signed.actor),
            _ => None,
        });
        self.signers = signers.collect::<HashSet<_>>().len() as u64;
    }

    /// Whether so much was looked into for what `actor` is refused that it is enough for one
    /// request. What others are refused leaves everybody their share, and all shares together are
    /// no more than what one may have who is alone.
    fn is_enough(&self, actor: &str) -> bool {
        let own = self.refused.get(actor).copied().unwrap_or(0);
        self.refused.values().sum::<u64>() >= REFUSED_CONTENT_BYTES
            && own >= REFUSED_CONTENT_BYTES / self.signers.max(1)
    }

    /// Refuse what there is no room for by what is known without the parts of contents. Those of
    /// others have to be looked into, and one request is refused only so much after that.
    pub fn pre_check(&mut self, members: &Members, entry: &Entry) -> Result<(), Full> {
        let Entry::Signed(signed) = entry else {
            return Ok(());
        };
        if self.progress != Progress::Done {
            return Ok(());
        }
        self.has_room_signed(members, signed, |usage, content| usage.least_of(content))?;
        if signed.contents.iter().any(|c| self.is_open(c)) && self.is_enough(&signed.actor) {
            return Err(Full {
                limit: "refusedContentBytes",
                max: REFUSED_CONTENT_BYTES,
                news: None,
            });
        }
        Ok(())
    }

    /// Whether the parts of a content have to be looked at to tell what it takes.
    fn is_open(&self, digest: &Digest) -> bool {
        !self.contents.contains_key(digest)
            && !self.whole.contains_key(digest)
            && self.blobs.get(digest).is_some_and(|b| b.parts > 0)
    }

    /// What a content takes at least, by what is known of it.
    fn least_of(&self, digest: Digest) -> u64 {
        let whole = self.whole.get(&digest).copied();
        whole.unwrap_or_else(|| match self.blobs.get(&digest) {
            Some(stored) => stored.least,
            None => CONTENT_BYTES + CONTENT_PART,
        })
    }

    /// Keep what was found out about contents for something that is refused, so that nobody has to
    /// look into them again for the same.
    fn remember(&mut self, signed: &Signed, lists: &Lists) {
        let mut looked = 0;
        for digest in signed
            .contents
            .iter()
            .filter(|c| self.is_open(c))
            .copied()
            .collect::<Vec<_>>()
        {
            let sized = self.size_of(digest, lists);
            if sized.is_final {
                self.whole.insert(digest, sized.content.bytes);
            }
            if let Some(stored) = self.blobs.get_mut(&digest) {
                stored.least = stored.least.max(sized.least);
                looked += u64::from(stored.bytes).max(REFUSED_CONTENT_LEAST);
            }
        }
        if looked > 0 {
            *self.refused.entry(signed.actor.clone()).or_default() += looked;
        }
    }

    /// Count something that is about to be stored, if there is room for it. [`settle`](Self::settle)
    /// has to follow once it is stored or not.
    pub fn take(
        &mut self,
        members: &Members,
        oid: &str,
        entry: &Entry,
        lists: &Lists,
    ) -> Result<(), Full> {
        if self.progress == Progress::Done {
            let room = self.has_room(members, entry, lists);
            if let (Err(_), Entry::Signed(signed)) = (&room, entry) {
                self.remember(signed, lists);
            }
            room?;
        }
        self.add_new(oid, entry, lists);
        Ok(())
    }

    /// Count something that comes in, whether or not there is room for it.
    pub fn add_new(&mut self, oid: &str, entry: &Entry, lists: &Lists) {
        if self.progress == Progress::None {
            return;
        }
        if !self.is_complete() {
            self.fresh.insert(oid.to_owned());
        }
        if let Entry::Blob { digest, parts, .. } = entry
            && !self.blobs.contains_key(digest)
        {
            self.arrived.insert(*digest, Parts::new());
            if !parts.is_empty() {
                self.lists.insert(*digest, Some(parts.clone()));
            }
        }
        self.enter(entry, lists);
    }

    /// What was taken is stored by now, but for what was given back.
    pub fn settle(&mut self) {
        self.arrived = HashMap::new();
        self.lists = HashMap::new();
        self.refused = HashMap::new();
        self.signers = 0;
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
                for content in &signed.contents {
                    if leave(&mut share.contents, *content) {
                        share.bytes -= self.contents.get(content).map_or(0, |c| c.bytes);
                    }
                }
            }
            Entry::Blob { digest, .. } => self.give_back_blob(*digest),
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

    fn give_back_blob(&mut self, digest: Digest) {
        let Some(stored) = self.blobs.remove(&digest) else {
            return;
        };
        self.whole.remove(&digest);
        self.lists.remove(&digest);
        let waited = self.arrived.remove(&digest).unwrap_or_default();
        let mut changes = of_part(&waited, stored.bytes.into());
        changes.iter_mut().for_each(|(_, more)| *more = -*more);
        if !waited.is_empty() {
            self.waiting.insert(digest, waited);
        }
        if let Some(content) = self.contents.get(&digest).filter(|c| c.is_here) {
            let unknown = CONTENT_BYTES + CONTENT_PART;
            changes.push((digest, unknown as i64 - content.bytes as i64));
            for others in [&mut self.waiting, &mut self.arrived] {
                others
                    .values_mut()
                    .for_each(|w| w.retain(|(c, _)| *c != digest));
            }
            self.waiting.retain(|_, w| !w.is_empty());
        }
        self.change(&changes);
        if let Some(content) = self.contents.get_mut(&digest) {
            content.is_here = false;
        }
    }

    /// What a content takes, if its parts are in `lists` or came with this request.
    fn size_of(&self, digest: Digest, lists: &Lists) -> Sized {
        let mut sized = Sized {
            content: Content {
                bytes: CONTENT_BYTES + CONTENT_PART,
                is_here: false,
            },
            least: CONTENT_BYTES + CONTENT_PART,
            missing: Parts::new(),
            arrived: Parts::new(),
            is_final: false,
        };
        let Some(stored) = self.blobs.get(&digest) else {
            return sized;
        };
        let bytes = &mut sized.content.bytes;
        sized.content.is_here = true;
        if let Some(whole) = self.whole.get(&digest) {
            *bytes = *whole;
            return sized;
        }
        *bytes = CONTENT_BYTES + u64::from(stored.bytes);
        sized.least = stored.least;
        if stored.parts == 0 {
            return sized;
        }
        let list = self.lists.get(&digest).or_else(|| lists.get(&digest));
        let Some(list) = list.and_then(Option::as_ref) else {
            *bytes += of_parts(stored.parts, CONTENT_PART);
            return sized;
        };
        let mut least = *bytes;
        for &(part, times) in list {
            let there = self.blobs.get(&part).map(|b| u64::from(b.bytes));
            *bytes += of_parts(times, there.unwrap_or(CONTENT_PART));
            least += match there {
                // It may turn out to be small.
                None => {
                    sized.missing.push((part, times));
                    of_parts(times, 0)
                }
                // It may be given back.
                Some(bytes) if self.arrived.contains_key(&part) => {
                    sized.arrived.push((part, times));
                    of_parts(times, bytes.min(CONTENT_PART))
                }
                Some(bytes) => of_parts(times, bytes),
            };
        }
        sized.least = least;
        sized.is_final = sized.missing.is_empty() && sized.arrived.is_empty();
        sized
    }

    /// Go by what a content takes from now on, but for those who name it already.
    fn keep(&mut self, digest: Digest, sized: Sized) {
        if sized.is_final {
            self.whole.insert(digest, sized.content.bytes);
        }
        self.contents.insert(digest, sized.content);
        for (part, times) in sized.missing {
            self.waiting.entry(part).or_default().push((digest, times));
        }
        for (part, times) in sized.arrived {
            self.arrived.entry(part).or_default().push((digest, times));
        }
    }

    /// How much more each content takes once this blob is here.
    fn changes(&self, digest: Digest, bytes: u64, parts: &Parts) -> Vec<(Digest, i64)> {
        let waiting = self.waiting.get(&digest);
        let mut changes = waiting.map_or(Vec::new(), |w| of_part(w, bytes));
        if self.contents.get(&digest).is_some_and(|c| !c.is_here) {
            let part = |&(part, times): &(Digest, u32)| {
                let there = self.blobs.get(&part);
                of_parts(times, there.map_or(CONTENT_PART, |b| b.bytes.into()))
            };
            let all = bytes + parts.iter().map(part).sum::<u64>();
            changes.push((digest, all as i64 - CONTENT_PART as i64));
        }
        changes
    }

    /// Contents take more or less than before.
    fn change(&mut self, changes: &[(Digest, i64)]) {
        for (digest, more) in changes {
            if let Some(content) = self.contents.get_mut(digest) {
                content.bytes = content.bytes.saturating_add_signed(*more);
            }
            for share in self.by.values_mut() {
                if share.contents.contains_key(digest) {
                    share.bytes = share.bytes.saturating_add_signed(*more);
                }
            }
        }
    }

    fn enter_blob(&mut self, digest: Digest, bytes: u64, parts: &Parts) {
        if self.blobs.contains_key(&digest) {
            return;
        }
        let changes = self.changes(digest, bytes, parts);
        let count = parts.iter().map(|(_, times)| *times).sum();
        let least = CONTENT_BYTES + bytes + of_parts(count, 0);
        let stored = Stored {
            bytes: u32::try_from(bytes).unwrap_or(u32::MAX),
            parts: count,
            least,
        };
        self.blobs.insert(digest, stored);
        self.change(&changes);
        let waited = self.waiting.remove(&digest);
        if let (Some(arrived), Some(waited)) = (self.arrived.get_mut(&digest), waited) {
            *arrived = waited;
        }
        if self.contents.get(&digest).is_some_and(|c| !c.is_here) {
            let lists = Lists::from([(digest, Some(parts.clone()))]);
            let sized = self.size_of(digest, &lists);
            self.keep(digest, sized);
        }
    }

    fn enter(&mut self, entry: &Entry, lists: &Lists) {
        match entry {
            Entry::Blob {
                digest,
                bytes,
                parts,
            } => self.enter_blob(*digest, *bytes, parts),
            Entry::Signed(signed) => {
                for content in &signed.contents {
                    if !self.contents.contains_key(content) {
                        self.keep(*content, self.size_of(*content, lists));
                    }
                }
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
                for content in &signed.contents {
                    if enter(&mut share.contents, *content) {
                        share.bytes += self.contents.get(content).map_or(0, |c| c.bytes);
                    }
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

    fn has_room(&mut self, members: &Members, entry: &Entry, lists: &Lists) -> Result<(), Full> {
        match entry {
            Entry::Signed(signed) => self.has_room_signed(members, signed, |usage, content| {
                usage.size_of(content, lists).content.bytes
            }),
            Entry::Intent { digest, bytes } => {
                if self.intents.contains_key(digest) {
                    return Ok(());
                }
                let more = [(*digest, *bytes as i64)];
                self.has_room_for(members, &more, |s| &s.intents)
            }
            Entry::Blob {
                digest,
                bytes,
                parts,
            } => {
                if self.blobs.contains_key(digest) {
                    return Ok(());
                }
                let more = self.changes(*digest, *bytes, parts);
                self.has_room_for(members, &more, |s| &s.contents)
            }
        }
    }

    /// Whether there is room for what a member signed, if a content that nobody named takes `size`.
    fn has_room_signed(
        &mut self,
        members: &Members,
        signed: &Signed,
        size: impl Fn(&Self, Digest) -> u64,
    ) -> Result<(), Full> {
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
        for content in &signed.contents {
            if share.is_none_or(|s| !s.contents.contains_key(content)) {
                let known = self.contents.get(content).copied();
                let known = known.map_or_else(|| size(self, *content), |c| c.bytes);
                bytes += known;
            }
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

    /// Whether what operations name may take so much `more`, each of them: somebody who names it
    /// has to have room for all that they name of it.
    fn has_room_for(
        &mut self,
        members: &Members,
        more: &[(Digest, i64)],
        named: impl Fn(&Share) -> &HashMap<Digest, u32>,
    ) -> Result<(), Full> {
        // How much more it is for each member, with all their keys. One whose key was revoked does
        // not count.
        let mut sums: BTreeMap<&str, (PublicKey, i64)> = BTreeMap::new();
        for (key, share) in &self.by {
            let names = |(digest, _): &&(Digest, i64)| named(share).contains_key(digest);
            let mut mine = more.iter().filter(names).peekable();
            if mine.peek().is_some() && members.keys(&share.actor).contains(key) {
                let sum = &mut sums.entry(&share.actor).or_insert((*key, 0)).1;
                *sum += mine.map(|(_, more)| more).sum::<i64>();
            }
        }
        let over = |(actor, (key, sum)): (&&str, &(PublicKey, i64))| {
            let more = u64::try_from(*sum).unwrap_or(0);
            let has = self.over(members, actor, (MEMBER_BYTES, more), |s| s.bytes)?;
            Some(((*actor).to_owned(), *key, has))
        };
        let full: Vec<_> = sums.iter().filter_map(over).collect();
        if full.is_empty() {
            return Ok(());
        }
        for (digest, _) in more.iter().filter(|(_, more)| *more > 0) {
            let mut naming = HashSet::new();
            for (key, share) in &self.by {
                if named(share).contains_key(digest) && members.keys(&share.actor).contains(key) {
                    naming.insert(share.actor.as_str());
                }
            }
            // Room with one of them is enough.
            let is_full = |actor: &&str| full.iter().any(|(f, ..)| f == actor);
            if !naming.is_empty() && naming.iter().all(is_full) {
                let who = full.iter().filter(|(f, ..)| naming.contains(f.as_str()));
                let who = who.cloned().collect();
                return Err(self.full(("memberBytes", MEMBER_BYTES), who));
            }
        }
        Ok(())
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
}
