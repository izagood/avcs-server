//! One repository: every request as a function from its parts to an [`Answer`].
//!
//! These block, on the disk and on locks. The binding calls them off the async threads, and
//! only one write per repository at a time, so what a write checks still holds when it stores.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use avcs_core::identity::PublicKey;
use avcs_core::value::Map;
use avcs_core::{Value, assert_interop_safe, base64, canonicalize, compute_oid};
use avcs_objects::{self as objects, Blob, Decision, Operation, OperationKind, Promotion};
use avcs_store::membership::Roster;
use avcs_store::redaction::Redactions;
use avcs_store::{ObjectStore, Put, StoreError};
use axum::body::Bytes;
use serde::de::{DeserializeOwned, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value as Json, json};
use tokio::sync::watch;

use crate::answer::{Answer, UNUSABLE};
use crate::auth::{Credential, Nonces, Signed, Spent};
use crate::errors::Failure;
use crate::integrate::Integrations;
use crate::limits::{
    BATCH_OBJECTS, BODY_MEMORY, FETCH_BYTES, FETCH_OIDS, LANDED_NAME_BYTES, LANDED_NAMES,
    LANDED_TOTAL, MEMBERSHIPS, OPERATION_DEPS, OTHER_COPIES, OTHER_COPIES_PER_MINUTE, PATH_BYTES,
    REDACTIONS, ROSTER_ATTEMPTS, SIG_ALG_BYTES, SIG_BYTES, SIG_KEY_ID_BYTES, SIGNED_BY,
    SMALL_ANSWER, UNAPPLIED_NAMED,
};
use crate::members::{
    Decided, Members, Role, Watched, gone, is_endorsed, is_revocation, is_usable, refused_name,
    see_to_revocations, signature,
};
use crate::refs;
use crate::upkeep::Upkeep;
use crate::usage::{COUNTED, Entry, Lists, Usage, has_long_path, is_overlong, parts, signer};
use crate::weight::is_over;

/// The ref to the set of landed workspaces.
const LANDED: &str = "workspaces.landed";

/// Who sent a request.
#[derive(Debug, Clone)]
pub struct Sender {
    /// The actor id.
    actor: String,
    /// The key the request was signed with. `None` for a root key.
    key: Option<PublicKey>,
}

impl Sender {
    /// Refuse whoever may not write at all, before anything of the body is looked at.
    pub fn may_write(&self, repo: &Repo) -> Result<(), Answer> {
        match self.role(&*repo.members()?) {
            Some(role) if role >= Role::Proposer => Ok(()),
            _ => Err(Answer::error(403, READ_ONLY)),
        }
    }

    /// Somebody who signed with `key`.
    #[cfg(test)]
    pub(crate) fn of(actor: &str, key: PublicKey) -> Self {
        let (actor, key) = (actor.to_owned(), Some(key));
        Self { actor, key }
    }

    /// The key, as text.
    pub(crate) fn key(&self) -> String {
        self.key.as_ref().map_or("root".into(), PublicKey::to_pem)
    }

    /// What the sender may do now. `None` when they are no member any more.
    fn role(&self, members: &Members) -> Option<Role> {
        match &self.key {
            None => Some(Role::Admin),
            Some(key) => members.role(&self.actor, |k| k == key),
        }
    }
}

/// Find out who sent a request, and spend its credential.
pub fn authenticate(
    members: &Members,
    roots: &[PublicKey],
    credential: &Credential,
    request: Signed<'_>,
    nonces: &Mutex<Nonces>,
    now: i64,
) -> Result<Sender, Answer> {
    let by = |key: &PublicKey| credential.is_signed_by(key, request);
    let (sender, key) = if let Some(root) = roots.iter().find(|key| by(key)) {
        let actor = "root".into();
        (Sender { actor, key: None }, *root)
    } else {
        let actor = credential.key_id.clone();
        let found = std::cell::Cell::new(None);
        let signed = |key: &PublicKey| {
            let signed = by(key);
            if signed {
                found.set(Some(*key));
            }
            signed
        };
        let role = members.role(&actor, signed);
        let Some(key) = role.and(found.get()) else {
            return Err(Answer::error(
                401,
                "the request is not signed by a member of this repository",
            ));
        };
        let sender = Sender {
            actor,
            key: Some(key),
        };
        (sender, key)
    };
    match lock(nonces).spend(credential, &key, now) {
        Ok(()) => Ok(sender),
        Err(Spent::Late) => Err(Answer::error(
            401,
            "request timestamp outside freshness window",
        )),
        Err(Spent::Used) => Err(Answer::error(401, "nonce already used (replay)")),
        Err(Spent::TooMany) => Err(Answer::again(429, "too many requests with this key", 60)),
        Err(Spent::Full) => Err(Answer::again(503, "too many requests", 60)),
    }
}

/// Lock, also when another thread panicked with the lock: what is guarded here stays consistent.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why an object is not taken.
#[derive(Debug, PartialEq)]
struct Refusal {
    status: u16,
    reason: String,
}

fn refuse<T>(status: u16, reason: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal {
        status,
        reason: reason.into(),
    })
}

/// What came of each object in a request.
type Verdicts = Vec<Option<Result<String, Refusal>>>;

/// The stored redactions that have no effect.
#[derive(Debug, Default)]
struct Unapplied {
    /// How many there are.
    count: usize,
    /// Their oids; of some kinds only the first thousand.
    oids: Vec<String>,
}

/// Something that is counted before it is stored.
struct Taken {
    oid: String,
    sig: Option<Value>,
    entry: Entry,
}

/// Whether there may be redactions that are stored and not yet applied. What is read then does not
/// hold for longer.
#[derive(Debug, Default)]
struct Unsettled {
    /// Changes whenever one of the others is set, and when there are other members than before.
    count: u64,
    writing: bool,
    comparing: bool,
}

/// An open repository.
#[derive(Debug)]
pub struct Repo {
    pub(crate) store: ObjectStore,
    roots: Vec<PublicKey>,
    decided: Decided,
    pub(crate) members: Mutex<Watched>,
    /// When each account last sent objects that are stored with another signature.
    copies: Mutex<HashMap<String, VecDeque<Instant>>>,
    pub(crate) integrations: Mutex<Integrations>,
    unapplied: Mutex<Unapplied>,
    unsettled: Mutex<Unsettled>,
    pub(crate) usage: Mutex<Usage>,
    /// What the log said last about each view, as a hash.
    pub(crate) told: Mutex<HashMap<String, String>>,
    pub(crate) upkeep: Mutex<Upkeep>,
    /// Answers of a moment ago, for others who ask the same.
    recent: Mutex<Vec<Recent>>,
    /// Held while packing, and while temporary files are removed.
    pub(crate) packing: Mutex<()>,
    /// Set when the server ends, so that no further pack is begun.
    pub(crate) ending: AtomicBool,
    /// Held while a request writes, or redactions are applied. No membership is stored without it.
    pub(crate) writing: Mutex<()>,
    /// Whether memberships came in since the copies of objects were compared: another copy of an
    /// object may be the better one now.
    pub(crate) compare: AtomicBool,
    /// Changes with every write.
    changed: watch::Sender<u64>,
}

impl Repo {
    /// A repository on `store`, which was opened with the same `roots`. This changes refs and evicts
    /// blobs, so there must be no [questions](Members::questions) left but those `decided`.
    pub fn new(
        store: ObjectStore,
        roots: Vec<PublicKey>,
        decided: Decided,
    ) -> Result<Self, Failure> {
        let repo = Self {
            store,
            roots,
            decided,
            members: Mutex::default(),
            copies: Mutex::default(),
            integrations: Mutex::default(),
            unapplied: Mutex::default(),
            unsettled: Mutex::default(),
            usage: Mutex::default(),
            told: Mutex::default(),
            upkeep: Mutex::default(),
            recent: Mutex::default(),
            packing: Mutex::default(),
            ending: AtomicBool::new(false),
            writing: Mutex::default(),
            compare: AtomicBool::new(false),
            changed: watch::Sender::new(0),
        };
        // A server that was killed may have stored a membership and not its ref.
        repo.point_at_members(&*repo.members()?)?;
        // Or a redaction, and not yet applied it.
        let done = repo.redact()?;
        if let Some(first) = done.damaged.first.into_iter().next() {
            // What it says to evict may still be there.
            let (oid, reason) = (first.oid, first.reason);
            return Err(StoreError::Corrupt { oid, reason }.into());
        }
        // Otherwise it is counted later, as it may take a while.
        if repo.countable()?.is_empty() {
            lock(&repo.usage).nothing_there();
        }
        if done.applied == 0 {
            // One that was applied before the server was killed may have left something.
            _ = repo.store.remove_leftovers(Duration::ZERO)?;
        }
        repo.see_to_packs()?;
        Ok(repo)
    }

    /// Apply the stored redactions. Those that no admin signed are left out, and told of. Only
    /// after everything of a request is stored, as who is an admin may depend on it, and for
    /// whoever does not hold `writing`. If a revocation is not there any more, this fails and
    /// evicts nothing.
    fn redact(&self) -> Result<Redactions, Failure> {
        self.redact_after(|| ())
    }

    /// [`redact`](Self::redact), calling `loaded` whenever the memberships were read.
    fn redact_after(&self, mut loaded: impl FnMut()) -> Result<Redactions, Failure> {
        let mut load = || {
            let roster = Roster::load(&self.store).map_err(Failure::of_memberships);
            loaded();
            roster
        };
        let mut attempts = || {
            // Reading them takes long if there are many, and nobody has to wait for it.
            for _ in 0..ROSTER_ATTEMPTS {
                let roster = load()?;
                let alone = lock(&self.writing);
                if let Some(done) = self.redact_by(&roster)? {
                    return Ok((alone, done));
                }
            }
            let alone = lock(&self.writing);
            for _ in 0..ROSTER_ATTEMPTS {
                if let Some(done) = self.redact_by(&load()?)? {
                    return Ok((alone, done));
                }
            }
            // Another program stores one after the other.
            Err(StoreError::LockTimeout("memberships".into()).into())
        };
        let (_alone, done) = attempts().inspect_err(|_: &Failure| lock(&self.members).forget())?;
        if done.applied > 0 {
            // Nobody else writes or packs, so whatever is temporary is of a writer that is gone,
            // and may hold what was just redacted.
            let _alone = lock(&self.packing);
            _ = self.store.remove_leftovers(Duration::ZERO)?;
            crate::log(
                "info",
                format_args!("{}: {} blobs redacted", self.name(), done.applied),
            );
        }
        let mut unapplied = lock(&self.unapplied);
        let known: HashSet<_> = unapplied.oids.drain(..).collect();
        let refused = done.refused.iter();
        let refused = refused.map(|oid| (oid, "no admin of now signed it"));
        let others = [&done.damaged, &done.foreign, &done.invalid];
        let listed = others.iter().flat_map(|l| &l.first);
        let listed = listed.map(|c| (&c.oid, c.reason.as_str()));
        let all: Vec<_> = refused.chain(listed).collect();
        let new = all.iter().filter(|(oid, _)| !known.contains(*oid));
        let new = new.map(|(oid, why)| format!("{oid} has no effect: {why}"));
        crate::log_first("warning", &self.name(), new);
        *unapplied = Unapplied {
            count: done.refused.len() + others.iter().map(|l| l.count).sum::<usize>(),
            oids: all.into_iter().map(|(oid, _)| oid.clone()).collect(),
        };
        drop(unapplied);
        lock(&self.unsettled).writing = false;
        Ok(done)
    }

    /// Apply the redactions by `roster`, for whoever holds `writing`. `None` if it lacks a
    /// membership that is there by now; nothing was changed then.
    fn redact_by(&self, roster: &Roster) -> Result<Option<Redactions>, Failure> {
        // Before asking whether the list is current: then one that it lacks was there before.
        let known = lock(&self.members).revoked().to_vec();
        if !roster.is_current().map_err(Failure::of_memberships)? {
            return Ok(None);
        }
        let there = roster.revocations();
        if let Some(oid) = known.iter().find(|oid| there.binary_search(oid).is_err()) {
            return Err(gone(oid));
        }
        if known != there {
            // Whoever asks who is a member goes by the same revocations from now on.
            lock(&self.members).forget();
        }
        Ok(roster.apply_redactions()?)
    }

    /// Compare all copies of each object that needs a signature, if memberships came in, and see to
    /// it that the best one is read. This can take long and does not keep others from writing.
    /// Tells whether an object may have lost its signature.
    pub(crate) fn compare_copies(&self) -> Result<bool, Failure> {
        if !self.compare.swap(false, Ordering::Relaxed) {
            return Ok(false);
        }
        {
            let mut unsettled = lock(&self.unsettled);
            unsettled.count += 1;
            unsettled.comparing = true;
        }
        // Until all of it succeeds, it is still to be done. A request that applies a redaction may
        // take a temporary file away from this.
        let result = self.store.compare_copies().map_err(Failure::from);
        let result = result.and_then(|done| {
            if done.replaced > 0 {
                // One of them may be a redaction that counts now.
                self.redact()?;
                self.wake();
                let n = done.replaced;
                let name = self.name();
                crate::log(
                    "info",
                    format_args!("{name}: {n} objects have a better copy now"),
                );
            }
            Ok(!done.lost.is_empty())
        });
        match &result {
            Ok(_) => lock(&self.unsettled).comparing = false,
            Err(_) => self.compare.store(true, Ordering::Relaxed),
        }
        result
    }

    /// Something else for each time that [`Unsettled`] holds, and `None` if it does not.
    pub(crate) fn unsettled(&self) -> Option<u64> {
        let u = lock(&self.unsettled);
        (u.writing || u.comparing).then_some(u.count)
    }

    /// The same for as long as no redaction or membership comes in, and `None` while one of them
    /// may still have to be applied.
    pub(crate) fn settled(&self) -> Option<u64> {
        let u = lock(&self.unsettled);
        (!u.writing && !u.comparing).then_some(u.count)
    }

    /// Begin or end a write that may let a redaction count.
    #[cfg(test)]
    pub(crate) fn unsettle(&self, writing: bool) {
        let mut u = lock(&self.unsettled);
        u.count += u64::from(writing);
        u.writing = writing;
    }

    /// The root keys, as text.
    pub(crate) fn root_keys(&self) -> Vec<String> {
        self.roots.iter().map(PublicKey::to_pem).collect()
    }

    /// What is stored that counts for a member.
    fn countable(&self) -> Result<Vec<String>, StoreError> {
        let mut oids = self.store.list_oids(None)?;
        let kind = |oid: &str| oid.rsplit_once('_').map_or(0, |(kind, _)| kind.len());
        oids.retain(|oid| {
            let kind = &oid[..kind(oid)];
            matches!(kind, "intent" | "blob") || COUNTED.contains(&kind)
        });
        // Operations name them, and it takes less if they are known by then.
        oids.sort_by_key(|oid| !oid.starts_with("blob_"));
        Ok(oids)
    }

    /// Count what was there at the start, if that is not done yet. Writes go on meanwhile, and are
    /// added to it. What cannot be used counts nothing.
    pub(crate) fn count_usage(&self) -> Result<(), Failure> {
        let (is_first, there, members) = {
            let _alone = lock(&self.writing);
            if lock(&self.usage).is_complete() {
                return Ok(());
            }
            let members = self.members()?;
            let left = lock(&self.usage).begin();
            let is_first = left.is_none();
            let there = left.map_or_else(|| self.countable(), Ok);
            if there.is_err() {
                // From the beginning the next time.
                *lock(&self.usage) = Usage::default();
            }
            (is_first, there?, members)
        };
        let (mut damaged, mut unread) = (Vec::new(), Vec::new());
        let mut error = None;
        for oid in there {
            match self.find(&oid) {
                Ok(object) => {
                    let entry = object.and_then(|o| Entry::of(&members, &oid, &o));
                    let count = |entry| {
                        self.with_lists(entry, |usage, lists| usage.found(&oid, entry, lists))
                    };
                    if let Some(Err(e)) = entry.as_ref().map(count) {
                        unread.push(oid);
                        error.get_or_insert(e);
                    }
                }
                Err(e @ (StoreError::Io { .. } | StoreError::LockTimeout(_))) => {
                    unread.push(oid);
                    error.get_or_insert(e);
                }
                Err(e) => damaged.push(format!("what cannot be used is not counted: {e}")),
            }
        }
        crate::log_first("warning", &self.name(), damaged.into_iter());
        lock(&self.usage).end(unread);
        // Said once, however often it is tried.
        error.filter(|_| is_first).map_or(Ok(()), |e| Err(e.into()))
    }

    /// Count `entry`, with the parts of the contents that it takes to know how large it is. Fails if
    /// the disk does not give them; those that cannot be used are left out.
    fn with_lists<T>(
        &self,
        entry: &Entry,
        count: impl FnOnce(&mut Usage, &Lists) -> T,
    ) -> Result<T, StoreError> {
        let mut lists = Lists::new();
        loop {
            let mut usage = lock(&self.usage);
            let lacks = usage.lacks(entry, &lists);
            if lacks.is_empty() {
                return Ok(count(&mut usage, &lists));
            }
            // Others may go on meanwhile.
            drop(usage);
            for digest in lacks {
                let blob = match self.find(&format!("blob_{digest:032x}")) {
                    Err(e @ (StoreError::Io { .. } | StoreError::LockTimeout(_))) => return Err(e),
                    blob => blob.ok().flatten(),
                };
                lists.insert(digest, blob.as_ref().map(parts));
            }
        }
    }

    /// Add something new to what its member has, if there is room for it.
    fn take(&self, members: &Members, taken: &Taken) -> Result<Result<(), Refusal>, StoreError> {
        let (oid, entry) = (&taken.oid, &taken.entry);
        let mut took = lock(&self.usage).pre_check(members, entry);
        if took.is_ok() {
            took = self.with_lists(entry, |usage, lists| usage.take(members, oid, entry, lists))?;
        }
        let full = match took {
            Ok(()) => return Ok(Ok(())),
            Err(full) => full,
        };
        let (limit, max) = (full.limit, full.max);
        if let Some((actor, sum)) = full.news {
            let name = self.name();
            crate::log(
                "warning",
                format_args!("{name}: {actor} has no more room: {limit} is {sum}, at most {max}"),
            );
        }
        Ok(refuse(413, format!("{limit} exceeds {max}")))
    }

    /// Whatever of a request was taken is stored by now, but for `lost`.
    fn settle(&self, lost: Vec<(usize, Taken)>) {
        let mut usage = lock(&self.usage);
        for (_, taken) in lost {
            usage.give_back(&taken.oid, &taken.entry);
        }
        usage.settle();
    }

    /// Whether what a request sent is certainly not stored, after an error.
    fn is_not_stored(&self, taken: &Taken) -> bool {
        let found = self.find(&taken.oid);
        found.is_ok_and(|old| old.is_none_or(|old| old.get("sig") != taken.sig.as_ref()))
    }

    /// How the repository is, for `/version`: what an operator or a member may have to look after.
    pub(crate) fn state(&self) -> Result<Json, Failure> {
        Ok(json!({
            "packFailed": self.pack_failed(),
            "unappliedRedactions": lock(&self.unapplied).count,
            "unconfirmedObjects": self.unconfirmed().len(),
            "unverifiedMemberships": self.members()?.unverified.len(),
        }))
    }

    /// For the log.
    pub(crate) fn name(&self) -> std::path::Display<'_> {
        let avcs = self.store.root();
        avcs.parent().unwrap_or(avcs).display()
    }

    /// The members as of now.
    pub fn members(&self) -> Result<Arc<Members>, Failure> {
        let mut watched = lock(&self.members);
        let before = watched.changes();
        let members = watched.get(&self.store, &self.roots, &self.decided)?;
        if watched.changes() != before {
            // Before anybody else goes by the new ones: what the old ones made is out of date.
            lock(&self.unsettled).count += 1;
        }
        Ok(members)
    }

    /// Fail if a revocation that was there is not there any more, or not as a root signed it. This
    /// keeps nobody else from asking who is a member.
    pub(crate) fn see_to_revocations(&self) -> Result<(), Failure> {
        see_to_revocations(&self.store, &self.roots, &self.members()?.revoked)
    }

    fn point_at_members(&self, members: &Members) -> Result<(), StoreError> {
        for (name, oid) in members.refs().into_values() {
            refs::point(&self.store, &name, oid)?;
        }
        Ok(())
    }

    /// Tells of every write from now on.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub(crate) fn wake(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    // ── reading ─────────────────────────────────────────────────────────────────────────────

    /// Answer a question about the whole repository. Whoever asks the same meanwhile gets the same
    /// answer, as when a write wakes all who wait: finding it takes time and memory.
    fn shared(
        &self,
        ask: Ask,
        find: impl FnOnce() -> Result<(Answer, bool), Answer>,
    ) -> Result<(Answer, bool), Answer> {
        // Held while finding it, so that the others wait for the answer and do not look, too.
        let mut recent = lock(&self.recent);
        // Read before looking: an answer may be newer than this says, but not older.
        let state = (*self.changed.borrow(), self.log_size());
        recent.retain(|r| r.state == state && r.at.elapsed() < Duration::from_secs(1));
        let same = recent.iter().find(|r| r.ask == ask);
        if let Some((body, news)) = same.and_then(|r| Some((r.body()?, r.news))) {
            let text = Bytes::from_owner(Shared(body));
            let retry_after = None;
            let status = 200;
            return Ok((
                Answer {
                    status,
                    body: text,
                    retry_after,
                    etag: None,
                    fault: None,
                },
                news,
            ));
        }
        let (answer, news) = find()?;
        let body = Arc::new(answer.body);
        recent.retain(|r| r.ask != ask);
        recent.truncate(7);
        recent.insert(
            0,
            Recent {
                ask,
                state,
                at: Instant::now(),
                news,
                kept: (body.len() <= SMALL_ANSWER).then(|| body.clone()),
                sent: Arc::downgrade(&body),
            },
        );
        let body = Bytes::from_owner(Shared(body));
        Ok((Answer { body, ..answer }, news))
    }

    /// Grows with whatever is stored, also by another process.
    fn log_size(&self) -> u64 {
        std::fs::metadata(self.store.root().join("objlog")).map_or(0, |m| m.len())
    }

    /// `GET /have`
    pub fn have(&self) -> Result<Answer, Answer> {
        let find = || Ok((Answer::text(list(&self.store.list_oids(None)?)), false));
        Ok(self.shared(Ask::Have, find)?.0)
    }

    /// The objects logged after position `since`, and the position now. A position counts lines
    /// of the log, also those that are left out here: repeated ones, and ones without an object.
    fn since(&self, since: usize) -> Result<(Vec<String>, usize), StoreError> {
        let mut lines = self.store.read_obj_log_lines()?;
        let cursor = lines.len();
        if since <= cursor {
            lines.drain(..since);
        }
        let mut told = HashSet::new();
        lines.retain(|oid| told.insert(oid.clone()));
        if lines.len() > 256 {
            let stored: HashSet<_> = self.store.list_oids(None)?.into_iter().collect();
            lines.retain(|oid| stored.contains(oid));
        } else {
            let mut there = Vec::with_capacity(lines.len());
            for oid in lines {
                if self.has(&oid)? {
                    there.push(oid);
                }
            }
            lines = there;
        }
        Ok((lines, cursor))
    }

    /// Whether an object is stored. Nothing is stored under what is not an oid.
    fn has(&self, oid: &str) -> Result<bool, StoreError> {
        match is_oid(oid) {
            true => self.store.has(oid),
            false => Ok(false),
        }
    }

    /// `GET /sync`
    pub fn sync(&self, since: usize) -> Result<Answer, Answer> {
        let find = || {
            let (oids, cursor) = self.since(since)?;
            let oids = list(&oids);
            let text = format!(r#"{{"cursor":{cursor},"oids":{oids}}}"#);
            Ok((Answer::text(text), false))
        };
        Ok(self.shared(Ask::Sync(since), find)?.0)
    }

    /// `GET /events`, without the waiting. Also tells whether there is any news.
    pub fn events(&self, since: usize) -> Result<(Answer, bool), Answer> {
        self.shared(Ask::Events(since), || {
            let (oids, cursor) = self.since(since)?;
            let news = !oids.is_empty();
            let refs = json!(self.store.list_refs()?);
            let oids = list(&oids);
            let text = format!(r#"{{"cursor":{cursor},"oids":{oids},"refs":{refs}}}"#);
            Ok((Answer::text(text), news))
        })
    }

    /// `GET /objects/:oid`
    pub fn object(&self, oid: &str) -> Result<Answer, Answer> {
        Ok(match self.find(oid)? {
            Some(object) => Answer::text(text(&object)?),
            None => Answer::not_found(),
        })
    }

    pub(crate) fn find(&self, oid: &str) -> Result<Option<Value>, StoreError> {
        if !self.has(oid)? {
            return Ok(None);
        }
        match self.store.get(oid) {
            Ok(object) => Ok(Some(object)),
            Err(StoreError::NotFound(_)) => Ok(None),
            // It is no object to this server, and nobody can send another copy that is.
            Err(StoreError::Corrupt { .. }) if self.store.unread(oid)?.is_some() => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `POST /objects/fetch`
    pub fn fetch(&self, oids: &[String]) -> Result<Answer, Answer> {
        // Written one after the other, so that only one is in memory in parts.
        let mut objects = String::from(r#"{"objects":["#);
        let mut bytes = 0;
        for oid in oids {
            let Some(object) = self.find(oid)? else {
                continue;
            };
            let object = text(&object)?;
            if bytes > 0 {
                objects.push(',');
            }
            bytes += object.len();
            objects.push_str(&object);
            // Checked after adding one: an answer without any would look like no progress.
            if bytes >= FETCH_BYTES {
                break;
            }
        }
        let truncated = bytes >= FETCH_BYTES;
        objects.push_str(&format!(r#"],"truncated":{truncated}}}"#));
        Ok(Answer::text(objects))
    }

    /// `GET /refs`
    pub fn refs(&self) -> Result<Answer, Answer> {
        Ok(Answer::ok(json!({ "refs": self.store.list_refs()? })))
    }

    /// `GET /unconfirmed`: what to send again, signed with another key.
    pub fn unconfirmed_oids(&self) -> Result<Answer, Answer> {
        Ok(Answer::ok(json!({ "oids": *self.unconfirmed() })))
    }

    /// `GET /landed`
    pub fn landed(&self) -> Result<Answer, Answer> {
        Ok(Answer::ok(json!({ "landed": self.landed_names()? })))
    }

    fn landed_names(&self) -> Result<BTreeSet<String>, Answer> {
        let Some(oid) = self.store.get_ref(LANDED)? else {
            return Ok(BTreeSet::new());
        };
        let blob = self.store.get(&oid)?;
        let data = base64::decode_lenient(blob.str_field("data").unwrap_or_default());
        // An error, not an empty set: the next write would make that the set.
        serde_json::from_slice(&data).map_err(|e| {
            let why = format!("{LANDED} points at {oid}: {e}");
            Answer::fault(500, "the set of landed workspaces cannot be read", why)
        })
    }

    // ── writing ─────────────────────────────────────────────────────────────────────────────

    /// `POST /landed`: add names to the set.
    pub fn land(&self, sender: &Sender, body: &[u8]) -> Result<Answer, Answer> {
        let _alone = lock(&self.writing);
        if sender.role(&*self.members()?) < Some(Role::Proposer) {
            return Err(Answer::error(403, READ_ONLY));
        }
        let shape = || Answer::error(400, "landed requires { workspaces: string[] }");
        let body = parse(body)?;
        let Some(Value::Arr(names)) = body.get("workspaces") else {
            return Err(shape());
        };
        if names.len() > LANDED_NAMES {
            return Err(Answer::too_large("landedNames", LANDED_NAMES));
        }
        let mut landed = self.landed_names()?;
        let before = landed.len();
        for name in names {
            let name = name.as_str().ok_or_else(shape)?;
            if name.len() > LANDED_NAME_BYTES {
                return Err(Answer::too_large("landedNameBytes", LANDED_NAME_BYTES));
            }
            landed.insert(name.to_owned());
        }
        if landed.len() > LANDED_TOTAL {
            return Err(Answer::too_large("landedTotal", LANDED_TOTAL));
        }
        if landed.len() > before {
            let blob = json!({
                "type": "blob",
                "data": base64::encode(json!(landed).to_string().as_bytes()),
                "encoding": "base64",
            });
            let blob = blob.into();
            let oid = self.store.put(&blob)?;
            if let Some(entry) = Entry::of(&*self.members()?, &oid, &blob) {
                let mut usage = lock(&self.usage);
                usage.add_new(&oid, &entry, &Lists::new());
                usage.settle();
            }
            self.store.set_ref(LANDED, &oid)?;
            self.wake();
        }
        Ok(Answer::ok(json!({ "landed": landed })))
    }

    /// `POST /objects`
    pub fn put(&self, sender: &Sender, body: &[u8]) -> Result<Answer, Answer> {
        let object = parse(body)?;
        match self.store_all(sender, vec![object])?.pop().flatten() {
            Some(Ok(oid)) => {
                let body = json!({ "oid": oid });
                Ok(Answer::ok(self.with_unapplied(body, &HashSet::from([oid]))))
            }
            Some(Err(r)) => Err(Answer::error(r.status, r.reason)),
            None => Err(Answer::error(500, "no verdict")),
        }
    }

    /// `POST /objects/batch`
    pub fn batch(&self, sender: &Sender, body: &[u8]) -> Result<Answer, Answer> {
        let Value::Obj(mut body) = parse(body)? else {
            return Err(Answer::error(400, "batch requires { objects: [...] }"));
        };
        let Some(Value::Arr(objects)) = body.remove("objects") else {
            return Err(Answer::error(400, "batch requires { objects: [...] }"));
        };
        if objects.len() > BATCH_OBJECTS {
            return Err(Answer::too_large("batchObjects", BATCH_OBJECTS));
        }
        let verdicts = self.store_all(sender, objects)?;
        let stored = verdicts.iter().flatten().flatten().cloned().collect();
        let results: Vec<_> = verdicts
            .into_iter()
            .map(|v| match v {
                Some(Ok(oid)) => json!({ "oid": oid, "status": "stored" }),
                Some(Err(r)) => json!({ "oid": null, "status": "rejected", "reason": r.reason }),
                None => json!({ "oid": null, "status": "rejected", "reason": "no verdict" }),
            })
            .collect();
        Ok(Answer::ok(
            self.with_unapplied(json!({ "results": results }), &stored),
        ))
    }

    /// Add the redactions that have no effect to the answer to a write, if there are any: those
    /// that were `sent` with it first, as there may be too many to name them all.
    fn with_unapplied(&self, mut body: Json, sent: &HashSet<String>) -> Json {
        let unapplied = lock(&self.unapplied);
        if !unapplied.oids.is_empty() {
            let (first, rest): (Vec<_>, Vec<_>) =
                unapplied.oids.iter().partition(|oid| sent.contains(*oid));
            let named = first.into_iter().chain(rest).take(UNAPPLIED_NAMED);
            body["unappliedRedactions"] = named.cloned().collect();
        }
        body
    }

    /// Check objects one by one, and store those that pass. Memberships come first, as they
    /// decide who may send the rest.
    fn store_all(&self, sender: &Sender, objects: Vec<Value>) -> Result<Verdicts, Answer> {
        let alone = lock(&self.writing);
        let mut verdicts: Verdicts = objects.iter().map(|_| None).collect();
        let mut seen = HashSet::new();
        let mut copies = 0;
        let is_membership = |o: &Value| o.str_field("type") == Some("membership");
        let is_redaction = |o: &Value| o.str_field("type") == Some("redaction");
        if objects.iter().filter(|o| is_redaction(o)).count() > REDACTIONS {
            return Err(Answer::too_large("redactions", REDACTIONS));
        }
        // Either may let a redaction count that did not.
        let mut redacts = false;
        let landed = self.store.get_ref(LANDED)?;
        let (first, rest): (Vec<_>, Vec<_>) = objects
            .into_iter()
            .enumerate()
            .partition(|(_, o)| is_membership(o));
        for group in [first, rest] {
            if group.is_empty() {
                continue;
            }
            let members = self.members()?;
            let role = sender.role(&members);
            let mut accepted = Vec::new();
            let mut granted = members.granted;
            for (at, object) in group {
                match self.check(&members, role, object, landed.as_deref(), &mut seen) {
                    Ok((oid, object)) => {
                        let old = match self.find(&oid) {
                            Err(StoreError::Corrupt { .. }) => None,
                            old => Some(old?),
                        };
                        let is_there = !matches!(old, Some(None));
                        let old = old.flatten();
                        let is_same = |old: &Value| old.get("sig") == object.get("sig");
                        copies += usize::from(is_there && !old.as_ref().is_some_and(is_same));
                        if !is_there && is_overlong(&object) {
                            let reason = format!("operationDeps exceeds {OPERATION_DEPS}");
                            verdicts[at] = Some(refuse(413, reason));
                            continue;
                        }
                        if !is_there && has_long_path(&object) {
                            verdicts[at] =
                                Some(refuse(413, format!("pathBytes exceeds {PATH_BYTES}")));
                            continue;
                        }
                        if let Some((status, reason)) = refused_name(&object).filter(|_| !is_there)
                        {
                            verdicts[at] = Some(refuse(status, reason));
                            continue;
                        }
                        let grants = is_membership(&object) && !is_revocation(&object);
                        granted += usize::from(grants && !self.has(&oid)?);
                        // One whose key was revoked counts for nobody, until it is signed again.
                        let kind = object.str_field("type").unwrap_or_default();
                        let counts = old.is_some_and(|o| {
                            matches!(kind, "intent" | "blob")
                                || signer(&members, kind, &o).is_some()
                        });
                        let entry = match counts {
                            true => None,
                            false => Entry::of(&members, &oid, &object),
                        };
                        let sig = object.get("sig").cloned();
                        let taken = entry.map(|entry| Taken { oid, sig, entry });
                        accepted.push((at, object, taken));
                    }
                    Err(refusal) => verdicts[at] = Some(Err(refusal)),
                }
            }
            if copies > OTHER_COPIES {
                return Err(Answer::too_large("otherCopies", OTHER_COPIES));
            }
            if granted > MEMBERSHIPS && granted > members.granted {
                return Err(Answer::too_large("memberships", MEMBERSHIPS));
            }
            if copies > 0 && !accepted.is_empty() {
                self.count_copies(&sender.actor)?;
            }
            let news = accepted.iter().filter_map(|(.., new)| new.as_ref());
            lock(&self.usage).expect(news.map(|new| &new.entry));
            let (mut taken, mut has_room) = (Vec::new(), Vec::new());
            for (at, object, new) in accepted {
                if let Some(new) = new {
                    match self.take(&members, &new) {
                        Ok(Ok(())) => taken.push((at, new)),
                        Ok(Err(refusal)) => {
                            verdicts[at] = Some(Err(refusal));
                            continue;
                        }
                        Err(e) => {
                            // Nothing of these is stored yet.
                            self.settle(taken);
                            return Err(e.into());
                        }
                    }
                }
                has_room.push((at, object));
            }
            let accepted = has_room;
            if accepted
                .iter()
                .any(|(_, o)| is_redaction(o) || is_membership(o))
            {
                redacts = true;
                // Before the log grows by them.
                let mut unsettled = lock(&self.unsettled);
                unsettled.count += 1;
                unsettled.writing = true;
            }
            let stored = self.store_checked(accepted, &mut verdicts);
            taken.retain(|(at, taken)| match &stored {
                Ok(unchanged) => unchanged.contains(at),
                Err(_) => self.is_not_stored(taken),
            });
            self.settle(taken);
            stored?;
        }
        // Also when it was there already: applying it may have failed the last time.
        drop(alone);
        if redacts {
            self.redact()?;
        }
        Ok(verdicts)
    }

    /// Returns which of `accepted` changed nothing, as they were there already.
    fn store_checked(
        &self,
        accepted: Vec<(usize, Value)>,
        verdicts: &mut Verdicts,
    ) -> Result<HashSet<usize>, Answer> {
        let mut unchanged = HashSet::new();
        if accepted.is_empty() {
            return Ok(unchanged);
        }
        let (at, objects): (Vec<_>, Vec<_>) = accepted.into_iter().unzip();
        let stored = self.store.put_many(&objects);
        let has_members = objects
            .iter()
            .any(|o| o.str_field("type") == Some("membership"));
        let is_news = |puts: &Vec<Put>| puts.iter().any(|put| !put.existed || put.replaced);
        if has_members && stored.as_ref().map_or(true, is_news) {
            self.compare.store(true, Ordering::Relaxed);
        }
        // Also after an error, as some may be stored.
        if has_members && stored.is_err() {
            lock(&self.members).forget();
        }
        self.wake();
        let mut new = HashSet::new();
        for ((at, put), object) in at.into_iter().zip(stored?).zip(&objects) {
            if put.existed && !put.replaced {
                unchanged.insert(at);
            } else if object.str_field("type") == Some("membership") {
                new.extend(object.str_field("actorId"));
            }
            verdicts[at] = Some(match put.unreadable {
                false => Ok(put.oid),
                true => refuse(409, format!("the stored copy of {} is damaged", put.oid)),
            });
        }
        if has_members {
            let members = self.members()?;
            self.point_at_members(&members)?;
            let without = members.without_ref(|actor| new.contains(actor));
            crate::log_first("warning", &self.name(), without.into_iter());
            self.wake();
        }
        Ok(unchanged)
    }

    /// Comparing copies is expensive, so an account may ask for it only so often.
    fn count_copies(&self, actor: &str) -> Result<(), Answer> {
        const MINUTE: Duration = Duration::from_secs(60);
        let mut copies = lock(&self.copies);
        copies.retain(|_, times| {
            times.retain(|t| t.elapsed() < MINUTE);
            !times.is_empty()
        });
        let times = copies.entry(actor.to_owned()).or_default();
        if times.len() >= OTHER_COPIES_PER_MINUTE {
            let reason = "too many requests with objects that are stored with another signature";
            return Err(Answer::again(429, reason, 60));
        }
        times.push_back(Instant::now());
        Ok(())
    }

    /// Whether this sender may store this object. Returns its oid, and it without the claimed one.
    fn check(
        &self,
        members: &Members,
        role: Option<Role>,
        object: Value,
        landed: Option<&str>,
        seen: &mut HashSet<String>,
    ) -> Result<(String, Value), Refusal> {
        let (Value::Obj(mut map), Some(role)) = (object, role) else {
            return match role {
                None => refuse(403, "the sender is not a member any more"),
                Some(_) => refuse(400, "object must have a string `type`"),
            };
        };
        if role < Role::Proposer {
            return refuse(403, READ_ONLY);
        }
        let Some(kind) = map.get("type").and_then(Value::as_str).map(str::to_owned) else {
            return refuse(400, "object must have a string `type`");
        };
        if !is_type(&kind) {
            return refuse(
                400,
                "a `type` is 1 to 64 lowercase letters, digits, `_` and `-`",
            );
        }
        if let Some(sig) = map.get("sig") {
            if kind == "blob" {
                return refuse(400, "a blob has no `sig`");
            }
            if !is_sig(sig) {
                return refuse(
                    400,
                    "a `sig` is { keyId, alg, sig }, all of them short strings",
                );
            }
        }
        map.remove("oid");
        let oid = address(&kind, &map).or_else(|e| refuse(400, e))?;
        let object = Value::Obj(map);
        authorize(members, &self.roots, role, &kind, &object)?;
        if kind == "operation" && !has_known_kind(&object) {
            return refuse(400, "the `kind` of this operation is not known here");
        }
        has_form(&kind, &object)?;
        if kind == "redaction" && landed.is_some_and(|l| object.str_field("blobOid") == Some(l)) {
            return refuse(409, "this server keeps the landed workspaces in that blob");
        }
        if !seen.insert(oid.clone()) {
            return refuse(400, "the request holds this object twice");
        }
        Ok((oid, object))
    }
}

const READ_ONLY: &str = "role reader may not write";

fn address(kind: &str, map: &Map) -> Result<String, String> {
    let object = Value::Obj(map.clone());
    assert_interop_safe(&object, kind).map_err(|e| e.to_string())?;
    compute_oid(kind, map).map_err(|e| e.to_string())
}

/// Whether an operation is of a kind that can be reduced here. With another one, nobody can tell
/// with this version what the files are like.
fn has_known_kind(operation: &Value) -> bool {
    let kind = operation.get("body").and_then(|b| b.str_field("kind"));
    kind.is_some_and(|k| !matches!(k.into(), OperationKind::Other(_)))
}

/// Whether an object has the form that a reduction needs. An intent may lack fields, as only some
/// operations go by it, and clients send such ones.
///
/// Whether the contents that an operation names are here is not asked: they may come later, and a
/// reduction leaves it out until then.
fn has_form(kind: &str, object: &Value) -> Result<(), Refusal> {
    fn read<T: DeserializeOwned>(kind: &str, object: &Value) -> Result<T, Refusal> {
        object
            .to_typed()
            .or_else(|e| refuse(400, format!("this is no {kind}: {e}")))
    }
    let is_blob = |oid: &String| oid.starts_with("blob_") && is_oid(oid);
    match kind {
        "operation" => {
            let Operation { body, target, .. } = read(kind, object)?;
            let contents = [&body.blob_oid, &body.base_blob_oid];
            let mut contents = contents.into_iter().flatten();
            if !contents.all(|oid| oid.is_empty() || is_blob(oid)) {
                return refuse(
                    400,
                    "a content of an operation is named by the oid of a blob",
                );
            }
            // The target takes the place of a path that is not there.
            let of = |path: &Option<String>| path.clone().unwrap_or(target.entity_id.clone());
            let paths = match body.kind {
                OperationKind::Note => vec![],
                OperationKind::RenameFile => vec![of(&body.from_path), of(&body.path)],
                _ => vec![of(&body.path)],
            };
            if !paths.iter().all(|path| is_path(path)) {
                return refuse(
                    400,
                    "a path is relative, with `/` between names, and leads to no `.`, `..`, `.git` or `.avcs`",
                );
            }
        }
        "blob" => {
            let blob: Blob = read(kind, object)?;
            if !blob.chunks.iter().flatten().all(is_blob) {
                return refuse(400, "the `chunks` of a blob are oids of blobs");
            }
        }
        "evidence" => drop(read::<objects::Evidence>(kind, object)?),
        "decision" => drop(read::<Decision>(kind, object)?),
        "promotion" => drop(read::<Promotion>(kind, object)?),
        _ => {}
    }
    Ok(())
}

/// Whether a file may have this path: it stays within the directory of whoever writes the files,
/// and out of what git and avcs keep there. Some file systems do not tell upper from lower case.
fn is_path(path: &str) -> bool {
    let is_own = |name: &str| {
        [".git", ".avcs"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
    };
    let is_name = |name: &str| !matches!(name, "" | "." | "..") && !is_own(name);
    !path.contains('\0') && path.split('/').all(is_name)
}

/// The types of object that count because a member they name signed them.
pub(crate) const SIGNED: [&str; 8] = [
    "operation",
    "evidence",
    "decision",
    "approval",
    "promotion",
    "override",
    "release",
    "redaction",
];

/// Whether `object`, of one of the [`SIGNED`] types, would be accepted from its signer today.
pub(crate) fn confirmed(members: &Members, kind: &str, object: &Value) -> bool {
    authorize(members, &[], Role::Proposer, kind, object).is_ok()
}

/// Whether an object may be stored: some count only with the signature of a member who may make
/// them, and are refused without it. The others change nothing by being there.
fn authorize(
    members: &Members,
    roots: &[PublicKey],
    sender: Role,
    kind: &str,
    object: &Value,
) -> Result<(), Refusal> {
    let actor = |field| object.get(field).and_then(|a| a.str_field("id"));
    let by = || object.str_field("by");
    let (signers, least) = match kind {
        "operation" => (vec![actor("actor")], Role::Proposer),
        "evidence" => (vec![actor("producedBy")], Role::Proposer),
        "decision" => (vec![actor("decidedBy")], Role::Reviewer),
        "approval" | "promotion" => (vec![by()], Role::Reviewer),
        "override" => (vec![by()], Role::Admin),
        "redaction" => {
            let target = object.str_field("blobOid").unwrap_or_default();
            if !(target.starts_with("blob_") && is_oid(target))
                || object.str_field("reason").is_none()
            {
                return refuse(400, "a redaction needs a blobOid and a reason");
            }
            (vec![by()], Role::Admin)
        }
        "release" => {
            let Some(Value::Arr(names)) = object.get("signedBy") else {
                return refuse(400, "a release needs a list `signedBy`");
            };
            if names.len() > SIGNED_BY {
                return refuse(413, format!("signedBy exceeds {SIGNED_BY}"));
            }
            let names: BTreeSet<_> = names.iter().map(Value::as_str).collect();
            (names.into_iter().collect(), Role::Proposer)
        }
        "membership" => {
            if sender < Role::Admin {
                return refuse(403, "only an admin or a root may send memberships");
            }
            if !is_endorsed(roots, object) {
                return refuse(403, "no root key of this server signed this membership");
            }
            if !is_usable(object) {
                return refuse(
                    400,
                    "a membership needs an actorId, a role and a usable key",
                );
            }
            return Ok(());
        }
        "protection" | "policy" if sender < Role::Admin => {
            return refuse(403, format!("only an admin may send a {kind}"));
        }
        "integration" => {
            return refuse(
                403,
                "integration objects are authored by the integration queue; they cannot be pushed",
            );
        }
        _ => return Ok(()),
    };
    let Some((oid, sig)) = signature(kind, object) else {
        return refuse(403, "object is unsigned");
    };
    let role = signers
        .into_iter()
        .flatten()
        .filter_map(|who| members.role(who, |key| key.verify(&oid, sig)))
        .max();
    match role {
        None => refuse(403, "object is not signed by the member it names"),
        Some(r) if r < least => refuse(403, format!("role {r:?} is below {least:?}")),
        Some(_) => Ok(()),
    }
}

/// A question about a whole repository.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Ask {
    Have,
    Sync(usize),
    Events(usize),
}

/// The answer to one, and what the repository was like then.
#[derive(Debug)]
struct Recent {
    ask: Ask,
    state: (u64, u64),
    at: Instant,
    news: bool,
    /// Only a small answer is kept.
    kept: Option<Arc<Bytes>>,
    /// Any other is there for as long as it is being sent to somebody.
    sent: Weak<Bytes>,
}

impl Recent {
    fn body(&self) -> Option<Arc<Bytes>> {
        self.kept.clone().or_else(|| self.sent.upgrade())
    }
}

struct Shared(Arc<Bytes>);

impl AsRef<[u8]> for Shared {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Oids as JSON. Nothing in one has to be escaped.
fn list(oids: &[String]) -> String {
    let mut text = String::with_capacity(2 + oids.iter().map(|o| o.len() + 3).sum::<usize>());
    text.push('[');
    for (i, oid) in oids.iter().enumerate() {
        text.push_str(if i > 0 { ",\"" } else { "\"" });
        text.push_str(oid);
        text.push('"');
    }
    text.push(']');
    text
}

/// An object as JSON.
pub(crate) fn text(object: &Value) -> Result<String, Answer> {
    canonicalize(object)
        .map_err(|e| Answer::fault(500, UNUSABLE, format!("a stored object is no JSON: {e}")))
}

pub(crate) fn parse(body: &[u8]) -> Result<Value, Answer> {
    if is_over(body, BODY_MEMORY) {
        return Err(Answer::too_large("bodyMemory", BODY_MEMORY));
    }
    std::str::from_utf8(body)
        .ok()
        .and_then(|text| Value::from_json(text).ok())
        .ok_or_else(|| Answer::error(400, "invalid JSON"))
}

/// The body of `POST /objects/fetch`.
#[derive(Deserialize)]
struct Fetch {
    oids: Asked,
}

/// The oids that a fetch asks for: only what can be an oid, and no more than are allowed.
#[derive(Default)]
struct Asked {
    oids: Vec<String>,
    /// How long the list was.
    count: usize,
}

impl<'de> Deserialize<'de> for Asked {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_seq(AskedVisitor)
    }
}

struct AskedVisitor;

impl<'de> Visitor<'de> for AskedVisitor {
    type Value = Asked;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of oids")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Asked, A::Error> {
        let mut asked = Asked::default();
        while let Some(Item(oid)) = list.next_element()? {
            asked.count += 1;
            asked.oids.extend(oid.filter(|_| asked.count <= FETCH_OIDS));
        }
        Ok(asked)
    }
}

/// An oid, or nothing for all else that may be in a list.
struct Item(Option<String>);

impl<'de> Deserialize<'de> for Item {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_any(ItemVisitor)
    }
}

struct ItemVisitor;

impl<'de> Visitor<'de> for ItemVisitor {
    type Value = Item;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("anything")
    }

    fn visit_str<E>(self, text: &str) -> Result<Item, E> {
        Ok(Item(is_oid(text).then(|| text.to_owned())))
    }

    fn visit_unit<E>(self) -> Result<Item, E> {
        Ok(Item(None))
    }

    fn visit_bool<E>(self, _: bool) -> Result<Item, E> {
        Ok(Item(None))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Item, E> {
        Ok(Item(None))
    }

    fn visit_u64<E>(self, _: u64) -> Result<Item, E> {
        Ok(Item(None))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Item, E> {
        Ok(Item(None))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, list: A) -> Result<Item, A::Error> {
        IgnoredAny.visit_seq(list).map(|_| Item(None))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Item, A::Error> {
        IgnoredAny.visit_map(map).map(|_| Item(None))
    }
}

/// The oids in the body of `POST /objects/fetch`.
pub fn asked(body: &[u8]) -> Result<Vec<String>, Answer> {
    match serde_json::from_slice::<Fetch>(body) {
        Ok(fetch) if fetch.oids.count > FETCH_OIDS => {
            Err(Answer::too_large("fetchOids", FETCH_OIDS))
        }
        Ok(fetch) if body.trim_ascii_start().starts_with(b"{") => Ok(fetch.oids.oids),
        Err(e) if !e.is_data() => Err(Answer::error(400, "invalid JSON")),
        _ => Err(Answer::error(400, "fetch requires { oids: [...] }")),
    }
}

fn is_type(kind: &str) -> bool {
    let is_word = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-');
    (1..=64).contains(&kind.len()) && kind.bytes().all(is_word)
}

/// Whether this has the form of a signature. It is no part of what an oid stands for, so nothing
/// else would tell what is in it.
fn is_sig(sig: &Value) -> bool {
    let parts = [
        ("keyId", SIG_KEY_ID_BYTES),
        ("alg", SIG_ALG_BYTES),
        ("sig", SIG_BYTES),
    ];
    let is_short = |(name, max)| sig.str_field(name).is_some_and(|s| s.len() <= max);
    sig.as_obj().is_some_and(|o| o.len() == parts.len()) && parts.into_iter().all(is_short)
}

/// Whether `oid` is a type, `_`, and 32 lowercase hex digits.
pub(crate) fn is_oid(oid: &str) -> bool {
    oid.rsplit_once('_').is_some_and(|(kind, hex)| {
        let is_hex = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        is_type(kind) && hex.len() == 32 && hex.bytes().all(is_hex)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::Kind;
    use crate::limits::{
        CONTENT_BYTES, CONTENT_PART, CONTENT_PART_LEAST, MEMBER_BYTES, MEMBER_DEPS,
        MEMBER_OPERATIONS, OPERATION_DEP_BYTES,
    };
    use crate::usage::memory;
    use std::cell::Cell;

    fn repo(dir: &std::path::Path) -> Repo {
        let store = ObjectStore::new(dir);
        store.init().unwrap();
        Repo::new(store, Vec::new(), Decided::default()).unwrap()
    }

    #[test]
    fn who_asks_the_same_of_the_same_repository_shares_the_answer() {
        let dirs = [(); 2].map(|()| tempfile::tempdir().unwrap());
        let [one, other] = dirs.each_ref().map(|d| repo(d.path()));
        let found = Cell::new(0);
        let large = "x".repeat(SMALL_ANSWER + 1);
        let ask = |repo: &Repo, ask, text: &str| {
            let find = || {
                found.set(found.get() + 1);
                Ok((Answer::text(text.to_owned()), true))
            };
            let (answer, news) = repo.shared(ask, find).unwrap();
            assert!(news);
            (answer.body, found.replace(0))
        };
        assert_eq!(ask(&one, Ask::Sync(1), "a"), ("a".into(), 1));
        assert_eq!(ask(&one, Ask::Sync(1), "b"), ("a".into(), 0));
        // Not with another question, nor with another repository.
        assert_eq!(ask(&one, Ask::Sync(2), "c"), ("c".into(), 1));
        assert_eq!(ask(&one, Ask::Events(1), "d"), ("d".into(), 1));
        assert_eq!(ask(&other, Ask::Sync(1), "e"), ("e".into(), 1));
        // Not after a write, by this server or by another process.
        one.wake();
        assert_eq!(ask(&one, Ask::Sync(1), "f"), ("f".into(), 1));
        let blob = json!({ "type": "blob", "data": "eA==", "encoding": "base64" });
        one.store.put(&blob.into()).unwrap();
        assert_eq!(ask(&one, Ask::Sync(1), "g"), ("g".into(), 1));
        // A large one only for as long as somebody has it.
        let (held, count) = ask(&one, Ask::Have, &large);
        assert_eq!((held.len(), count), (large.len(), 1));
        assert_eq!(ask(&one, Ask::Have, "h").1, 0);
        drop(held);
        assert_eq!(ask(&one, Ask::Have, "h"), ("h".into(), 1));
    }

    use avcs_core::identity::{Keypair, generate_keypair, sign_message};

    fn signed(mut object: Json, key: &Keypair) -> Value {
        let kind = object["type"].as_str().unwrap().to_owned();
        let oid = compute_oid(&kind, Value::from(object.clone()).as_obj().unwrap()).unwrap();
        let sig = sign_message(&key.private_key, &oid).unwrap();
        object["sig"] = json!({ "keyId": "k", "alg": "ed25519", "sig": sig });
        object.into()
    }

    /// A repository with these members, of whom each may produce evidence.
    fn with_members(dir: &std::path::Path, members: &[(&str, &Keypair)]) -> Repo {
        with(dir, "proposer", members)
    }

    fn with_admin(dir: &std::path::Path, who: &str, key: &Keypair) -> Repo {
        with(dir, "admin", &[(who, key)])
    }

    fn with(dir: &std::path::Path, role: &str, members: &[(&str, &Keypair)]) -> Repo {
        let root = generate_keypair().unwrap();
        let roots = vec![PublicKey::from_pem(&root.public_key).unwrap()];
        let store = ObjectStore::new(dir).with_roots(roots.clone());
        store.init().unwrap();
        for (who, key) in members {
            let m = json!({ "type": "membership", "actorId": who, "publicKey": key.public_key,
                "role": role, "issuedBy": "root", "createdAt": "t" });
            store.put(&signed(m, &root)).unwrap();
        }
        Repo::new(store, roots, Decided::default()).unwrap()
    }

    fn evidence(who: &str, n: u32, key: &Keypair) -> Value {
        let by = json!({ "kind": "ci_bot", "id": who });
        let evidence = json!({ "type": "evidence", "forOps": [], "kind": "unit_test",
            "result": "pass", "producedBy": by, "createdAt": n.to_string() });
        signed(evidence, key)
    }

    fn root() -> Sender {
        Sender {
            actor: "root".into(),
            key: None,
        }
    }

    fn public(key: &Keypair) -> PublicKey {
        PublicKey::from_pem(&key.public_key).unwrap()
    }

    /// The status for each object, and why those that are refused are.
    fn send(repo: &Repo, objects: Vec<Value>) -> Vec<(u16, String)> {
        let verdicts = repo.store_all(&root(), objects).unwrap();
        let said = |v: Option<Result<_, Refusal>>| match v.unwrap() {
            Ok(_) => (200, String::new()),
            Err(r) => (r.status, r.reason),
        };
        verdicts.into_iter().map(said).collect()
    }

    fn statuses(repo: &Repo, objects: Vec<Value>) -> Vec<u16> {
        send(repo, objects).into_iter().map(|(s, _)| s).collect()
    }

    fn operation(who: &str, n: u32, intent: &str, deps: &[String], key: &Keypair) -> Value {
        let operation = json!({ "type": "operation", "sessionOid": "s", "intentOid": intent,
            "actor": { "kind": "human", "id": who },
            "target": { "entityKind": "file", "entityId": "a" }, "body": { "kind": "note" },
            "causalDeps": deps, "declaredPurpose": "p", "lamport": 1, "createdAt": n.to_string() });
        signed(operation, key)
    }

    fn deps(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("operation_{i:032x}")).collect()
    }

    /// The same repository after a start, with everything counted.
    fn again(repo: Repo) -> Repo {
        let repo = Repo::new(repo.store, repo.roots, Decided::default()).unwrap();
        repo.count_usage().unwrap();
        repo
    }

    #[test]
    fn a_member_has_room_for_so_many_bytes_with_all_their_keys() {
        let dir = tempfile::tempdir().unwrap();
        let [a, a2, b] = [(); 3].map(|()| generate_keypair().unwrap());
        let repo = with_members(dir.path(), &[("a", &a), ("a", &a2), ("b", &b)]);
        let first = evidence("a", 0, &a);
        let size = memory(&first);
        // Room for two more.
        lock(&repo.usage).add("a", public(&a), [MEMBER_BYTES - 2 * size, 0, 0]);
        assert_eq!(
            statuses(&repo, vec![first.clone(), first.clone()]),
            [200, 400]
        );
        // What is there already takes nothing.
        assert_eq!(statuses(&repo, vec![first.clone()]), [200]);
        let more = vec![
            evidence("a", 1, &a2),
            evidence("a", 2, &a),
            operation("a", 3, "i", &[], &a2),
            evidence("b", 4, &b),
            json!({ "type": "intent", "title": "x" }).into(),
        ];
        let said = send(&repo, more);
        let said: Vec<_> = said.iter().map(|(s, why)| (*s, why.as_str())).collect();
        let full = (413, "memberBytes exceeds 536870912");
        assert_eq!(said, [(200, ""), full, full, (200, ""), (200, "")]);
        assert_eq!(statuses(&repo, vec![first]), [200]);
        assert_eq!(repo.store.list_oids(Some("evidence")).unwrap().len(), 3);
    }

    #[test]
    fn a_member_has_room_for_so_many_operations() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let repo = with_members(dir.path(), &[("a", &a), ("b", &b)]);
        lock(&repo.usage).add("a", public(&a), [0, MEMBER_OPERATIONS - 1, 0]);
        let said = send(
            &repo,
            vec![
                operation("a", 0, "i", &[], &a),
                operation("a", 1, "i", &[], &a),
                operation("b", 2, "i", &[], &b),
                evidence("a", 3, &a),
            ],
        );
        let status: Vec<_> = said.iter().map(|(s, _)| *s).collect();
        assert_eq!(status, [200, 413, 200, 200]);
        assert_eq!(said[1].1, "memberOperations exceeds 50000");
    }

    #[test]
    fn a_member_has_room_for_so_many_names_of_operations() {
        let dir = tempfile::tempdir().unwrap();
        let a = generate_keypair().unwrap();
        let repo = with_members(dir.path(), &[("a", &a)]);
        lock(&repo.usage).add("a", public(&a), [0, 0, MEMBER_DEPS - 5]);
        let said = send(
            &repo,
            vec![
                operation("a", 0, "i", &deps(3), &a),
                // The same ones count again.
                operation("a", 1, "i", &deps(3), &a),
                operation("a", 2, "i", &deps(2), &a),
                operation("a", 3, "i", &[], &a),
            ],
        );
        let status: Vec<_> = said.iter().map(|(s, _)| *s).collect();
        assert_eq!(status, [200, 413, 200, 200]);
        assert_eq!(said[1].1, "memberOperationDeps exceeds 30000000");
    }

    #[test]
    fn an_operation_names_only_so_many_others() {
        let dir = tempfile::tempdir().unwrap();
        let a = generate_keypair().unwrap();
        let repo = with_members(dir.path(), &[("a", &a)]);
        // Also while nothing is counted yet.
        lock(&repo.usage).recount();
        let long = operation("a", 0, "i", &deps(OPERATION_DEPS + 1), &a);
        let said = send(
            &repo,
            vec![
                operation("a", 1, "i", &deps(OPERATION_DEPS), &a),
                long.clone(),
            ],
        );
        assert_eq!(
            said,
            [
                (200, String::new()),
                (413, "operationDeps exceeds 16384".into())
            ]
        );
        // One that is there already stays, and may be sent again.
        repo.store.put(&long).unwrap();
        assert_eq!(statuses(&repo, vec![long]), [200]);
    }

    #[test]
    fn a_path_has_only_so_many_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let a = generate_keypair().unwrap();
        let repo = with_members(dir.path(), &[("a", &a)]);
        let make = |n: usize, kind: &str, field: &str, bytes: usize| {
            // Bytes count, and not characters.
            let long = "é".repeat(bytes / 2) + &"x".repeat(bytes % 2);
            let mut op = json!({ "type": "operation", "sessionOid": "s", "intentOid": "i",
                "actor": { "kind": "human", "id": "a" }, "declaredPurpose": "p", "lamport": n,
                "target": { "entityKind": "file", "entityId": "f" }, "createdAt": "t",
                "body": { "kind": kind, "path": "to", "fromPath": "from" }, "causalDeps": [] });
            match field {
                "entityId" => {
                    op["body"] = json!({ "kind": kind });
                    op["target"][field] = long.into();
                }
                _ => op["body"][field] = long.into(),
            }
            signed(op, &a)
        };
        let mut n = 0;
        for kind in [
            "put_file",
            "edit_file",
            "delete_file",
            "rename_file",
            "note",
        ] {
            for field in ["path", "fromPath", "entityId"] {
                n += 2;
                let fits = make(n, kind, field, PATH_BYTES);
                let long = make(n + 1, kind, field, PATH_BYTES + 1);
                let said = send(&repo, vec![fits, long.clone()]);
                let refused = (413, "pathBytes exceeds 4096".into());
                assert_eq!(said, [(200, String::new()), refused], "{kind} {field}");
                // One that is there already stays, and may be sent again.
                repo.store.put(&long).unwrap();
                assert_eq!(statuses(&repo, vec![long]), [200], "{kind} {field}");
            }
        }
        // And it is read as before.
        assert!(repo.reduce("main", &|| false).unwrap().result.is_ok());
    }

    #[test]
    fn the_name_of_a_new_member_has_only_so_many_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let [root, key] = [(); 2].map(|()| generate_keypair().unwrap());
        let roots = vec![PublicKey::from_pem(&root.public_key).unwrap()];
        let store = ObjectStore::new(dir.path()).with_roots(roots.clone());
        store.init().unwrap();
        let repo = Repo::new(store, roots, Decided::default()).unwrap();
        let make = |who: &str, more: Json| {
            let mut m = json!({ "type": "membership", "actorId": who, "role": "proposer",
                "publicKey": key.public_key, "issuedBy": "root", "createdAt": "t" });
            m.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            signed(m, &root)
        };
        let (long, control) = (
            "actorIdBytes exceeds 128",
            "an actorId has no control characters",
        );
        for (fits, refused, status, why) in [
            ("x".repeat(128), "x".repeat(129), 413, long),
            // Bytes in JSON count, and not characters.
            ("é".repeat(64), "é".repeat(64) + "x", 413, long),
            ("\"".repeat(64), "\"".repeat(64) + "x", 413, long),
            ("a b".into(), "a\nb".into(), 400, control),
            ("a".into(), "a\u{1b}".into(), 400, control),
            ("b".into(), "b\u{7f}".into(), 400, control),
            ("c".into(), "c\u{85}".into(), 400, control),
        ] {
            let new = make(&refused, json!({}));
            // Only that one is refused.
            let said = send(&repo, vec![new.clone(), make(&fits, json!({}))]);
            assert_eq!(said, [(status, why.into()), (200, String::new())]);
            assert!(repo.members().unwrap().keys(&refused).is_empty());
            // It is one that gives a role, whatever else it says.
            let null = make(&refused, json!({ "revokedAt": null }));
            assert_eq!(statuses(&repo, vec![null]), [status]);

            // One that is there already stays, and may be sent again.
            repo.store.put(&new).unwrap();
            assert_eq!(statuses(&repo, vec![new]), [200]);
            assert_eq!(repo.members().unwrap().keys(&refused), [public(&key)]);
        }
    }

    #[test]
    fn a_member_with_any_name_can_be_revoked() {
        for name in ["x".repeat(200), "a\u{1b}".into()] {
            let dir = tempfile::tempdir().unwrap();
            let [root, key] = [(); 2].map(|()| generate_keypair().unwrap());
            let roots = vec![PublicKey::from_pem(&root.public_key).unwrap()];
            let store = ObjectStore::new(dir.path()).with_roots(roots.clone());
            store.init().unwrap();
            let mut m = json!({ "type": "membership", "actorId": name, "role": "proposer",
                "publicKey": key.public_key, "issuedBy": "root", "createdAt": "t" });
            store.put(&signed(m.clone(), &root)).unwrap();
            let repo = Repo::new(store, roots, Decided::default()).unwrap();
            assert_eq!(repo.members().unwrap().keys(&name), [public(&key)]);
            m["revokedAt"] = "t".into();
            assert_eq!(statuses(&repo, vec![signed(m, &root)]), [200]);
            assert!(repo.members().unwrap().keys(&name).is_empty());
        }
    }

    #[test]
    fn the_same_list_counts_once_for_each_member() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let repo = with_members(dir.path(), &[("a", &a), ("b", &b)]);
        let made = [
            operation("a", 0, "i", &deps(100), &a),
            operation("a", 1, "i", &deps(100), &a),
            operation("a", 2, "i", &deps(99), &a),
            operation("b", 3, "i", &deps(100), &b),
        ];
        let one = memory(&made[0]);
        // Without what it was built on.
        assert_eq!(one, memory(&operation("a", 0, "i", &[], &a)));
        assert_eq!(statuses(&repo, made.to_vec()), [200; 4]);
        let check = |repo: &Repo| {
            let usage = lock(&repo.usage);
            assert_eq!(
                usage.of(&public(&a)),
                [3 * one + 199 * OPERATION_DEP_BYTES, 3, 299]
            );
            assert_eq!(
                usage.of(&public(&b)),
                [one + 100 * OPERATION_DEP_BYTES, 1, 100]
            );
        };
        check(&repo);
        let repo = again(repo);
        check(&repo);
        // There is room for one with a list that is there, and not for one with another.
        let used = lock(&repo.usage).of(&public(&a))[0];
        lock(&repo.usage).add("a", public(&a), [MEMBER_BYTES - used - one, 0, 0]);
        let more = [98, 100].map(|n| operation("a", 9, "i", &deps(n), &a));
        assert_eq!(statuses(&repo, more.to_vec()), [413, 200]);
    }

    #[test]
    fn an_intent_counts_for_everybody_whose_operations_name_it() {
        let [a, b, c] = [(); 3].map(|()| generate_keypair().unwrap());
        let intent: Value = json!({ "type": "intent", "title": "x".repeat(1000) }).into();
        let oid = compute_oid("intent", intent.as_obj().unwrap()).unwrap();
        let made = [
            operation("a", 0, &oid, &[], &a),
            operation("a", 1, &oid, &[], &a),
            operation("b", 2, &oid, &[], &b),
            operation("c", 3, "i", &[], &c),
        ];
        let sizes = [&made[0], &made[2], &made[3]].map(memory);
        for at in 0..=made.len() {
            let dir = tempfile::tempdir().unwrap();
            let repo = with_members(dir.path(), &[("a", &a), ("b", &b), ("c", &c)]);
            let mut objects = made.to_vec();
            objects.insert(at, intent.clone());
            for object in objects {
                assert_eq!(statuses(&repo, vec![object]), [200]);
            }
            let check = |repo: &Repo| {
                let of = |key| lock(&repo.usage).of(&public(key))[0];
                assert_eq!(of(&a), 2 * sizes[0] + memory(&intent));
                assert_eq!(of(&b), sizes[1] + memory(&intent));
                assert_eq!(of(&c), sizes[2]);
            };
            check(&repo);
            check(&again(repo));
        }
        // It takes room, whichever of them comes last.
        for objects in [[&made[0], &intent], [&intent, &made[0]]] {
            let dir = tempfile::tempdir().unwrap();
            let repo = with_members(dir.path(), &[("a", &a)]);
            let room = sizes[0] + memory(&intent) - 1;
            lock(&repo.usage).add("a", public(&a), [MEMBER_BYTES - room, 0, 0]);
            let objects = objects.map(Clone::clone).to_vec();
            assert_eq!(statuses(&repo, objects), [200, 413]);
        }
    }

    #[test]
    fn an_intent_needs_room_with_one_of_those_who_name_it() {
        let [a, a2, b, c] = [(); 4].map(|()| generate_keypair().unwrap());
        let members = [("a", &a), ("a", &a2), ("b", &b), ("c", &c)];
        let intent: Value = json!({ "type": "intent", "title": "x".repeat(1000) }).into();
        let oid = compute_oid("intent", intent.as_obj().unwrap()).unwrap();
        let size = memory(&intent);
        let by_a = operation("a", 0, &oid, &[], &a);
        let by_a2 = operation("a", 1, &oid, &[], &a2);
        let by_b = operation("b", 2, &oid, &[], &b);
        let used = |repo: &Repo, key: &Keypair| lock(&repo.usage).of(&public(key))[0];
        // Leave a member so much room.
        let leave = |repo: &Repo, who: &str, key: &Keypair, room: u64| {
            let more = MEMBER_BYTES - used(repo, key) - room;
            lock(&repo.usage).add(who, public(key), [more, 0, 0]);
            more
        };
        // Who has no more room was named in the log.
        let told = |repo: &Repo, who: &str, key: &Keypair| {
            let entry = {
                let large = operation(who, 99, "i", &deps(200), key);
                Entry::of(&repo.members().unwrap(), "", &large).unwrap()
            };
            let members = repo.members().unwrap();
            let full = lock(&repo.usage)
                .take(&members, "", &entry, &Lists::new())
                .unwrap_err();
            full.news.is_none()
        };

        // Whoever names it first, and with however many keys.
        for named in [
            vec![&by_a, &by_b],
            vec![&by_b, &by_a],
            vec![&by_a, &by_a2, &by_b],
            vec![&by_b, &by_a2, &by_a],
        ] {
            let dir = tempfile::tempdir().unwrap();
            let repo = with_members(dir.path(), &members);
            let count = named.len();
            let named = named.into_iter().cloned().collect();
            assert_eq!(statuses(&repo, named), vec![200; count]);
            let added = leave(&repo, "a", &a, used(&repo, &a2) + size - 1);
            let before = [&a, &a2, &b].map(|key| used(&repo, key));
            assert_eq!(statuses(&repo, vec![intent.clone()]), [200]);
            let after = [&a, &a2, &b].map(|key| used(&repo, key));
            let by_a2 = if count == 3 { size } else { 0 };
            assert_eq!(
                after,
                [before[0] + size, before[1] + by_a2, before[2] + size]
            );
            assert!(after[0] + after[1] > MEMBER_BYTES);
            // Nothing new of the one, and all of the other.
            assert!(!told(&repo, "a", &a));
            let more = vec![
                evidence("a", 3, &a),
                evidence("a", 4, &a2),
                evidence("b", 5, &b),
            ];
            assert_eq!(statuses(&repo, more), [413, 413, 200]);
            assert_eq!(statuses(&repo, vec![intent.clone()]), [200]);
            // The same after a start, but for what was only added here.
            let after = [&a, &a2, &b].map(|key| used(&repo, key));
            let repo = again(repo);
            let counted = [&a, &a2, &b].map(|key| used(&repo, key));
            assert_eq!(counted, [after[0] - added, after[1], after[2]]);
            lock(&repo.usage).add("a", public(&a), [added, 0, 0]);
            let more = vec![evidence("a", 6, &a), evidence("b", 7, &b)];
            assert_eq!(statuses(&repo, more), [413, 200]);
            assert!(repo.find(&oid).unwrap().is_some());
        }

        // One member with two keys is one.
        for named in [vec![&by_a], vec![&by_a, &by_a2]] {
            let dir = tempfile::tempdir().unwrap();
            let repo = with_members(dir.path(), &members);
            let count = named.len() as u64;
            let named = named.into_iter().cloned().collect();
            statuses(&repo, named);
            // It counts for each key.
            let added = used(&repo, &a2) + count * size - 1;
            leave(&repo, "a", &a, added);
            assert_eq!(statuses(&repo, vec![intent.clone()]), [413]);
            assert!(told(&repo, "a", &a) || told(&repo, "a", &a2));
            lock(&repo.usage).give_room(&public(&a), 1);
            assert_eq!(statuses(&repo, vec![intent.clone()]), [200]);
        }

        // Several without room. The log names one each time.
        let dir = tempfile::tempdir().unwrap();
        let repo = with_members(dir.path(), &members);
        assert_eq!(statuses(&repo, vec![by_a.clone(), by_b.clone()]), [200; 2]);
        leave(&repo, "a", &a, size - 1);
        leave(&repo, "b", &b, size - 1);
        let entry = Entry::of(&repo.members().unwrap(), &oid, &intent).unwrap();
        let news = [(); 3].map(|()| {
            let members = repo.members().unwrap();
            let full = lock(&repo.usage)
                .take(&members, &oid, &entry, &Lists::new())
                .unwrap_err();
            full.news.map(|(actor, _)| actor)
        });
        assert_eq!(news, [Some("a".into()), Some("b".into()), None]);
        // Somebody whose operations do not name it changes nothing.
        assert_eq!(statuses(&repo, vec![evidence("c", 0, &c)]), [200]);
        assert_eq!(statuses(&repo, vec![intent]), [413]);
    }

    #[test]
    fn a_revoked_key_has_no_say_in_whether_there_is_room_for_an_intent() {
        let [a, b, root_key] = [(); 3].map(|()| generate_keypair().unwrap());
        let intent: Value = json!({ "type": "intent", "title": "x".repeat(1000) }).into();
        let oid = compute_oid("intent", intent.as_obj().unwrap()).unwrap();
        // Who has no room, who is revoked, and whether it is taken.
        for (full, revoked, status) in [
            (["a"].as_slice(), ["b"].as_slice(), 413),
            (&["b"], &["b"], 200),
            (&["a", "b"], &["a", "b"], 200),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let made = with_members(dir.path(), &[("a", &a), ("b", &b)]);
            let roots = [made.roots.clone(), vec![public(&root_key)]].concat();
            let store = ObjectStore::new(dir.path()).with_roots(roots.clone());
            let repo = Repo::new(store, roots, Decided::default()).unwrap();
            repo.count_usage().unwrap();
            let named = vec![
                operation("a", 0, &oid, &[], &a),
                operation("b", 1, &oid, &[], &b),
            ];
            assert_eq!(statuses(&repo, named), [200; 2]);
            let key = |who: &str| if who == "a" { &a } else { &b };
            for who in full {
                lock(&repo.usage).add(who, public(key(who)), [MEMBER_BYTES, 0, 0]);
            }
            for who in revoked {
                let m = json!({ "type": "membership", "actorId": who, "issuedBy": "root",
                    "publicKey": key(who).public_key, "role": "contributor", "createdAt": "t",
                    "revokedAt": "t" });
                assert_eq!(statuses(&repo, vec![signed(m, &root_key)]), [200]);
            }
            assert_eq!(statuses(&repo, vec![intent.clone()]), [status]);
        }
    }

    #[test]
    fn a_member_without_room_can_still_be_revoked_and_redact() {
        let dir = tempfile::tempdir().unwrap();
        let [a, a2, root_key] = [(); 3].map(|()| generate_keypair().unwrap());
        let made = with_admin(dir.path(), "a", &a);
        let blob: Value = json!({ "type": "blob", "data": "eA==", "encoding": "base64" }).into();
        let blob = made.store.put(&blob).unwrap();
        let roots = [made.roots.clone(), vec![public(&root_key)]].concat();
        let store = ObjectStore::new(dir.path()).with_roots(roots.clone());
        let repo = Repo::new(store, roots, Decided::default()).unwrap();
        repo.count_usage().unwrap();
        let full = [MEMBER_BYTES + 1, MEMBER_OPERATIONS + 1, MEMBER_DEPS + 1];
        lock(&repo.usage).add("a", public(&a), full);
        assert_eq!(statuses(&repo, vec![evidence("a", 0, &a)]), [413]);
        let redaction = json!({ "type": "redaction", "blobOid": blob, "reason": "r", "by": "a",
            "createdAt": "t" });
        assert_eq!(statuses(&repo, vec![signed(redaction, &a)]), [200]);
        let member = |key: &Keypair, more: Json| {
            let mut m = json!({ "type": "membership", "actorId": "a", "publicKey": key.public_key,
                "role": "admin", "issuedBy": "root", "createdAt": "t" });
            let more = more.as_object().unwrap().clone();
            m.as_object_mut().unwrap().extend(more);
            signed(m, &root_key)
        };
        let revoked = member(&a, json!({ "revokedAt": "t" }));
        assert_eq!(
            statuses(&repo, vec![revoked, member(&a2, json!({}))]),
            [200; 2]
        );
        // What the old key signed counts no more, until the new one signs it.
        assert_eq!(statuses(&repo, vec![evidence("a", 0, &a2)]), [200]);
        let old = operation("a", 1, "i", &[], &a);
        repo.store.put(&old).unwrap();
        let before = lock(&repo.usage).of(&public(&a2));
        let new = operation("a", 1, "i", &[], &a2);
        let more = memory(&new);
        for _ in 0..2 {
            assert_eq!(statuses(&repo, vec![new.clone()]), [200]);
            let after = lock(&repo.usage).of(&public(&a2));
            assert_eq!(after, [before[0] + more, 1, 0]);
        }
    }

    #[test]
    fn what_is_not_stored_takes_no_room() {
        let dir = tempfile::tempdir().unwrap();
        let a = generate_keypair().unwrap();
        let repo = with_members(dir.path(), &[("a", &a)]);
        let intent: Value = json!({ "type": "intent", "title": "x" }).into();
        let oid = compute_oid("intent", intent.as_obj().unwrap()).unwrap();
        assert_eq!(
            statuses(&repo, vec![operation("a", 0, &oid, &deps(9), &a)]),
            [200]
        );
        // Named before, and with a part that is known by then.
        let part = blob(&"YWJj".repeat(20_000));
        let whole = in_parts(&[(&part.1, 3)]);
        let early = edit("a", 5, &whole.1, "", &a);
        assert_eq!(statuses(&repo, vec![early]), [200]);
        let before = lock(&repo.usage).of(&public(&a));
        let objects = repo.store.root().join("objects");
        let shards = || {
            let shards = std::fs::read_dir(&objects).unwrap();
            shards.map(|s| s.unwrap().path()).chain([objects.clone()])
        };
        let allow = |mode| {
            for dir in shards().collect::<Vec<_>>() {
                let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
                std::fs::set_permissions(dir, mode).unwrap();
            }
        };
        allow(0o500);
        if std::fs::write(objects.join("x"), "").is_ok() {
            // Root may write everywhere.
            return;
        }
        let more = vec![
            operation("a", 1, &oid, &deps(9), &a),
            operation("a", 2, "i", &deps(8), &a),
            evidence("a", 3, &a),
            intent,
            edit("a", 4, &whole.1, &part.1, &a),
            whole.0,
            part.0,
        ];
        let failed = repo.store_all(&root(), more.clone());
        allow(0o700);
        assert_eq!(failed.unwrap_err().status, 500);
        assert_eq!(lock(&repo.usage).of(&public(&a)), before);
        assert_eq!(statuses(&repo, more), [200; 7]);
        let after = lock(&repo.usage).of(&public(&a));
        assert_eq!(lock(&again(repo).usage).of(&public(&a)), after);
    }

    #[test]
    fn requests_at_the_same_time_have_no_more_room() {
        let dir = tempfile::tempdir().unwrap();
        let a = generate_keypair().unwrap();
        let repo = with_members(dir.path(), &[("a", &a)]);
        lock(&repo.usage).add("a", public(&a), [0, MEMBER_OPERATIONS - 3, 0]);
        let stored: usize = std::thread::scope(|scope| {
            let (repo, a) = (&repo, &a);
            let one = move |n| statuses(repo, vec![operation("a", n, "i", &[], a)]) == [200];
            let all: Vec<_> = (0..8).map(|n| scope.spawn(move || one(n))).collect();
            all.into_iter()
                .map(|t| usize::from(t.join().unwrap()))
                .sum()
        });
        assert_eq!(stored, 3);
        assert_eq!(
            lock(&repo.usage).of(&public(&a))[1..],
            [MEMBER_OPERATIONS, 0]
        );
    }

    #[test]
    fn what_was_there_at_the_start_is_counted_once() {
        let dir = tempfile::tempdir().unwrap();
        let [a, stranger] = [(); 2].map(|()| generate_keypair().unwrap());
        let made = with_members(dir.path(), &[("a", &a)]);
        let there = [
            evidence("a", 0, &a),
            operation("a", 1, "i", &deps(5), &a),
            evidence("a", 2, &stranger),
        ];
        for e in &there {
            made.store.put(e).unwrap();
        }
        let repo = Repo::new(made.store, made.roots, Decided::default()).unwrap();
        let new = |n| operation("a", n, "i", &deps(5), &a);
        assert_eq!(statuses(&repo, vec![new(3)]), [200]);
        repo.count_usage().unwrap();
        assert_eq!(statuses(&repo, vec![new(4)]), [200]);
        repo.count_usage().unwrap();
        let sum = memory(&there[0]) + 3 * memory(&there[1]) + 5 * OPERATION_DEP_BYTES;
        assert_eq!(lock(&repo.usage).of(&public(&a)), [sum, 3, 15]);
    }

    #[test]
    fn what_comes_in_while_the_rest_is_counted_is_counted_once() {
        let dir = tempfile::tempdir().unwrap();
        let a = generate_keypair().unwrap();
        let repo = with_members(dir.path(), &[("a", &a)]);
        let members = repo.members().unwrap();
        let made = [0, 1].map(|n| operation("a", n, "i", &deps(5), &a));
        let [first, second] = made.each_ref().map(|o| {
            let oid = compute_oid("operation", o.as_obj().unwrap()).unwrap();
            let entry = Entry::of(&members, &oid, o).unwrap();
            (oid, entry)
        });
        let (mut usage, lists) = (Usage::default(), Lists::new());
        assert_eq!(usage.begin(), None);
        // Nothing is refused until all is counted.
        usage.add("a", public(&a), [MEMBER_BYTES, 0, 0]);
        usage.take(&members, &first.0, &first.1, &lists).unwrap();
        usage.found(&first.0, &first.1, &lists);
        usage.found(&second.0, &second.1, &lists);
        let sum = MEMBER_BYTES + 2 * memory(&made[0]) + 5 * OPERATION_DEP_BYTES;
        assert_eq!(usage.of(&public(&a)), [sum, 2, 10]);
        // The list is still there for the other one.
        usage.give_back(&first.0, &first.1);
        assert_eq!(usage.of(&public(&a)), [sum - memory(&made[0]), 1, 5]);
        usage.end(Vec::new());
        assert!(usage.take(&members, &first.0, &first.1, &lists).is_err());
    }

    #[test]
    fn what_cannot_be_read_keeps_nothing_else_from_being_counted() {
        let dir = tempfile::tempdir().unwrap();
        let a = generate_keypair().unwrap();
        let made = with_members(dir.path(), &[("a", &a)]);
        let there = [0, 1, 2].map(|n| evidence("a", n, &a));
        let files = there.each_ref().map(|e| {
            let oid = made.store.put(e).unwrap();
            let mut found = Vec::new();
            for shard in std::fs::read_dir(made.store.root().join("objects")).unwrap() {
                let file = shard.unwrap().path().join(format!("{oid}.json"));
                found.extend(file.exists().then_some(file));
            }
            found.remove(0)
        });
        std::fs::write(&files[1], "{").unwrap();
        let allow = |mode| {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
            std::fs::set_permissions(&files[2], mode).unwrap();
        };
        allow(0);
        if std::fs::read(&files[2]).is_ok() {
            // Root may read everything.
            return;
        }
        let repo = Repo::new(made.store, made.roots, Decided::default()).unwrap();
        let size = memory(&there[0]);
        let key = public(&a);
        let sum = || lock(&repo.usage).of(&key)[0];
        // Said the first time only.
        assert!(repo.count_usage().is_err());
        assert!(repo.count_usage().is_ok());
        assert_eq!(sum(), size);
        lock(&repo.usage).add("a", key, [MEMBER_BYTES - 2 * size + 1, 0, 0]);
        assert_eq!(statuses(&repo, vec![evidence("a", 3, &a)]), [413]);
        // What the disk gives later is added, once.
        allow(0o600);
        for _ in 0..2 {
            repo.count_usage().unwrap();
            assert_eq!(sum(), MEMBER_BYTES + 1);
        }
    }

    fn blob(data: &str) -> (Value, String) {
        let blob = json!({ "type": "blob", "data": data, "encoding": "base64" }).into();
        named(blob)
    }

    fn named(object: Value) -> (Value, String) {
        let kind = object.str_field("type").unwrap().to_owned();
        let oid = compute_oid(&kind, object.as_obj().unwrap()).unwrap();
        (object, oid)
    }

    /// A content of so many times each of these.
    fn in_parts(parts: &[(&str, usize)]) -> (Value, String) {
        let chunks = parts.iter().flat_map(|(oid, n)| vec![*oid; *n]);
        let chunks: Vec<_> = chunks.collect();
        named(
            json!({ "type": "blob", "data": "", "encoding": "base64", "chunked": true,
            "chunks": chunks })
            .into(),
        )
    }

    fn edit(who: &str, n: u32, content: &str, base: &str, key: &Keypair) -> Value {
        change("edit_file", who, n, [content, base], key)
    }

    fn change(kind: &str, who: &str, n: u32, [content, base]: [&str; 2], key: &Keypair) -> Value {
        let operation = json!({ "type": "operation", "sessionOid": "s", "intentOid": "i",
            "actor": { "kind": "human", "id": who },
            "target": { "entityKind": "file", "entityId": "a" },
            "body": { "kind": kind, "path": format!("{who}{n}"), "blobOid": content,
                "baseBlobOid": base },
            "causalDeps": [], "declaredPurpose": "p", "lamport": 1, "createdAt": n.to_string() });
        signed(operation, key)
    }

    /// Every order of so many things.
    fn orders(n: usize) -> Vec<Vec<usize>> {
        if n == 0 {
            return vec![vec![]];
        }
        let mut all = Vec::new();
        for order in orders(n - 1) {
            for at in 0..n {
                let mut order = order.clone();
                order.insert(at, n - 1);
                all.push(order);
            }
        }
        all
    }

    #[test]
    fn a_content_counts_for_everybody_whose_operations_name_it() {
        let [a, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let (small, small_oid) = blob("YWJj");
        let (part, part_oid) = blob(&"YWJj".repeat(20_000));
        let (whole, whole_oid) = in_parts(&[(&part_oid, 3), (&small_oid, 2)]);
        let made = [
            small,
            part,
            whole,
            edit("a", 0, &whole_oid, &small_oid, &a),
            edit("a", 1, &whole_oid, &whole_oid, &a),
            edit("b", 2, &small_oid, "", &b),
        ];
        let is_whole = 3 * 60_003 + 2 * CONTENT_PART_LEAST + CONTENT_BYTES;
        let is_small = CONTENT_BYTES + 6;
        for (n, order) in orders(made.len()).into_iter().step_by(11).enumerate() {
            let dir = tempfile::tempdir().unwrap();
            let repo = with_members(dir.path(), &[("a", &a), ("b", &b)]);
            let objects: Vec<_> = order.iter().map(|&i| made[i].clone()).collect();
            // With one request, or with one for each.
            if n % 2 == 0 {
                assert_eq!(statuses(&repo, objects), [200; 6]);
            } else {
                for object in objects {
                    assert_eq!(statuses(&repo, vec![object]), [200]);
                }
            }
            let check = |repo: &Repo| {
                let of = |key| lock(&repo.usage).of(&public(key))[0];
                let of_a = memory(&made[3]) + memory(&made[4]) + is_small;
                // Besides its parts, a list of them takes no more than any blob may.
                assert_eq!(of(&a), of_a + is_whole + 3, "{order:?}");
                assert_eq!(of(&b), memory(&made[5]) + is_small, "{order:?}");
            };
            check(&repo);
            if n % 8 == 0 {
                check(&again(repo));
            }
        }
    }

    #[test]
    fn a_member_has_room_for_contents_as_they_are_when_put_together() {
        let [a, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let (part, part_oid) = blob(&"YWJj".repeat(21_845));
        let (tiny, tiny_oid) = blob("YWJj");
        let (large, large_oid) = blob(&"YWJj".repeat(1 << 18));
        let long = in_parts(&[(&part_oid, 8_300)]);
        let fine = in_parts(&[(&tiny_oid, 32_768)]);
        let finer = in_parts(&[(&tiny_oid, 40_000)]);
        let few = in_parts(&[(&large_oid, 800)]);
        let full = (413, "memberBytes exceeds 536870912".to_owned());
        for ((whole, oid), part) in [
            (&long, &part),
            (&fine, &tiny),
            (&finer, &tiny),
            (&few, &large),
        ] {
            let count = |(blob, base): (&str, &str)| {
                let op = edit("a", 0, blob, base, &a);
                for order in orders(3) {
                    let dir = tempfile::tempdir().unwrap();
                    let repo = with_members(dir.path(), &[("a", &a), ("b", &b)]);
                    let made = [part, whole, &op];
                    let mut said = Vec::new();
                    for &i in &order {
                        said.extend(send(&repo, vec![made[i].clone()]));
                    }
                    // Whatever comes last.
                    let refused = said.iter().filter(|s| **s == full).count();
                    let taken = said.iter().filter(|s| s.0 == 200).count();
                    assert_eq!((refused, taken), (1, 2), "{order:?}");
                    assert!(lock(&repo.usage).of(&public(&a))[0] <= MEMBER_BYTES);
                    // Others go on, also with a content that is refused to somebody else.
                    let (other, other_oid) = blob_of_b();
                    let by_b = edit("b", 1, &other_oid, "", &b);
                    assert_eq!(statuses(&repo, vec![other, by_b]), [200; 2]);
                    let fold = repo.reduce("main", &|| false).unwrap();
                    assert_eq!(fold.result.unwrap().answer(None).status, 200);
                }
            };
            // As what the file is like then, or was before.
            match oid == &long.1 {
                true => count((&tiny_oid, oid)),
                false => count((oid, "")),
            }
        }
    }

    fn blob_of_b() -> (Value, String) {
        blob("Yg==")
    }

    #[test]
    fn a_blob_needs_room_with_one_of_those_who_name_each_content_of_it() {
        let [a, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let repo = with_members(dir.path(), &[("a", &a), ("b", &b)]);
        let (large, large_oid) = blob(&"YWJj".repeat(1 << 18));
        let wholes = [1, 2].map(|n| in_parts(&[(&large_oid, n)]));
        let ops = vec![
            wholes[0].0.clone(),
            wholes[1].0.clone(),
            edit("a", 0, &wholes[0].1, "", &a),
            edit("a", 1, &wholes[1].1, "", &a),
        ];
        assert_eq!(statuses(&repo, ops), [200; 4]);
        let used = lock(&repo.usage).of(&public(&a))[0];
        let more = 3 * (3 * (1 << 18) + 3 - CONTENT_PART);
        // There would be room for either.
        let left = MEMBER_BYTES - used - more + 1;
        lock(&repo.usage).add("a", public(&a), [left, 0, 0]);
        assert_eq!(statuses(&repo, vec![large.clone()]), [413]);
        // Who names one of them does not answer for the other.
        let by_b = edit("b", 2, &wholes[0].1, "", &b);
        assert_eq!(statuses(&repo, vec![by_b, large.clone()]), [200, 413]);
        let by_b = edit("b", 3, &wholes[1].1, "", &b);
        assert_eq!(statuses(&repo, vec![by_b, large]), [200; 2]);
        assert_eq!(lock(&repo.usage).of(&public(&a))[0], used + left + more);
    }

    /// Leave `who` only so much room.
    fn leave_room(repo: &Repo, who: &str, key: &Keypair, room: u64) {
        let mut usage = lock(&repo.usage);
        let used = usage.of(&public(key))[0];
        usage.add(who, public(key), [MEMBER_BYTES, 0, 0]);
        usage.give_room(&public(key), used + room);
    }

    /// Where an object is that is not in a pack.
    fn file_of(repo: &Repo, oid: &str) -> std::path::PathBuf {
        let shards = std::fs::read_dir(repo.store.root().join("objects")).unwrap();
        let mut files = shards.map(|s| s.unwrap().path().join(format!("{oid}.json")));
        files.find(|f| f.exists()).unwrap()
    }

    fn set_mode(path: &std::path::Path, mode: u32) {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(path, mode).unwrap();
    }

    #[test]
    fn who_has_no_room_does_not_answer_for_what_others_name() {
        let [a, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let repo = with_members(dir.path(), &[("a", &a), ("b", &b)]);
        let [first, second] = ["Yg==", "Yw=="].map(blob);
        let (part, part_oid) = blob(&"YWJj".repeat(21_845));
        let (whole, whole_oid) = in_parts(&[(&part_oid, 3)]);
        let named = [&first.1, &second.1, &part_oid];
        for (n, oid) in named.into_iter().enumerate() {
            let op = edit("a", n as u32, oid, "", &a);
            assert_eq!(statuses(&repo, vec![op]), [200]);
        }
        let by_b = |n, oid: &str| edit("b", n, oid, "", &b);
        for object in [
            first.0,
            by_b(0, &first.1),
            by_b(1, &second.1),
            second.0,
            by_b(2, &whole_oid),
            whole,
            part,
        ] {
            leave_room(&repo, "a", &a, 0);
            assert_eq!(statuses(&repo, vec![object]), [200]);
        }
        let known = Entry::of(&repo.members().unwrap(), "", &by_b(2, &whole_oid)).unwrap();
        assert!(lock(&repo.usage).lacks(&known, &Lists::new()).is_empty());
        leave_room(&repo, "a", &a, 0);
        assert_eq!(statuses(&repo, vec![edit("a", 9, "", "", &a)]), [413]);
    }

    #[test]
    fn what_is_known_of_a_content_is_enough_to_refuse_it_again() {
        let a = generate_keypair().unwrap();
        let (part, part_oid) = blob(&"YWJj".repeat(20_000));
        let (late, late_oid) = blob("YWJj");
        let done = in_parts(&[(&part_oid, 20)]);
        let open = in_parts(&[(&part_oid, 20), (&late_oid, 1)]);
        let full = (413, "memberBytes exceeds 536870912".to_owned());
        for (whole, oid) in [&done, &open] {
            let dir = tempfile::tempdir().unwrap();
            let repo = with_members(dir.path(), &[("a", &a)]);
            assert_eq!(statuses(&repo, vec![part.clone(), whole.clone()]), [200; 2]);
            let repo = again(repo);
            // More than it takes by the number of its parts, and less than with their sizes.
            leave_room(&repo, "a", &a, 20 * 40_000);
            let new = |n| edit("a", n, oid, "", &a);
            assert_eq!(send(&repo, vec![new(0)]), std::slice::from_ref(&full));
            let file = file_of(&repo, oid);
            set_mode(&file, 0);
            if std::fs::read(&file).is_ok() {
                // Root may read everything.
                return;
            }
            assert_eq!(
                send(&repo, vec![new(0), new(1)]),
                [&full, &full].map(Clone::clone)
            );
            // With room for that much it has to be looked into, and is not guessed.
            leave_room(&repo, "a", &a, 20 * 60_003 + (1 << 20));
            let failed = repo.store_all(&root(), vec![evidence("a", 2, &a), new(3)]);
            let is_done = *oid == done.1;
            assert_eq!(failed.is_ok(), is_done);
            set_mode(&file, 0o600);
            let more = [evidence("a", 2, &a), new(3)].to_vec();
            assert_eq!(statuses(&repo, more), [200; 2]);
        }
        // A part that is not here may turn out to be smaller than it counts for.
        let dir = tempfile::tempdir().unwrap();
        let repo = with_members(dir.path(), &[("a", &a)]);
        assert_eq!(statuses(&repo, vec![part, open.0]), [200; 2]);
        leave_room(&repo, "a", &a, 20 * 60_003 + 40_000);
        let new = |n| edit("a", n, &open.1, "", &a);
        assert_eq!(
            send(&repo, vec![new(0), new(1)]),
            [&full, &full].map(Clone::clone)
        );
        assert_eq!(statuses(&repo, vec![late, new(0)]), [200; 2]);
    }

    #[test]
    fn one_request_is_refused_only_so_much_that_has_to_be_looked_into() {
        let a = generate_keypair().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let repo = with_members(dir.path(), &[("a", &a)]);
        let (tiny, tiny_oid) = blob("YWJj");
        let (whole, oid) = in_parts(&[(&tiny_oid, 30_000), (&blob("Yg==").1, 1)]);
        assert_eq!(statuses(&repo, vec![tiny, whole]), [200; 2]);
        let by_parts = 30_001 * CONTENT_PART_LEAST;
        let entry = |n| edit("a", n, &oid, "", &a);
        // It takes some 2.4 MB itself.
        leave_room(&repo, "a", &a, by_parts + 30_001 * 80 + 20_000);
        let mut request: Vec<_> = (0..20).map(entry).collect();
        request.push(evidence("a", 0, &a));
        let mut said = send(&repo, request);
        assert_eq!(said.pop().unwrap().0, 200);
        let limits: Vec<_> = said
            .iter()
            .map(|(_, r)| r.split(' ').next().unwrap())
            .collect();
        let looked = limits.iter().filter(|l| **l == "memberBytes").count();
        assert!((2..10).contains(&looked), "{limits:?}");
        assert!(limits[looked..].iter().all(|l| *l == "refusedContentBytes"));
        // The next one begins anew.
        assert_eq!(
            send(&repo, vec![entry(19)])[0].1,
            "memberBytes exceeds 536870912"
        );
    }

    #[test]
    fn what_one_member_is_refused_leaves_the_others_their_share() {
        let keys = [(); 4].map(|()| generate_keypair().unwrap());
        let names = ["a", "b", "c", "d"];
        let members: Vec<_> = names.into_iter().zip(&keys).collect();
        let dir = tempfile::tempdir().unwrap();
        let repo = with_members(dir.path(), &members);
        let (tiny, tiny_oid) = blob("YWJj");
        let (late, late_oid) = blob("Yg==");
        let (whole, oid) = in_parts(&[(&tiny_oid, 30_000), (&late_oid, 1)]);
        assert_eq!(statuses(&repo, vec![tiny, whole]), [200; 2]);
        // For all but `b` it takes some more than there is room for, which only its parts tell.
        let room = 30_001 * CONTENT_PART_LEAST + 30_001 * 80 + 20_000;
        for i in [0, 2, 3] {
            leave_room(&repo, names[i], &keys[i], room);
        }
        let new = |i: usize, n| edit(names[i], n, &oid, "", &keys[i]);
        let looked = |said: &[(u16, String)]| {
            let is_looked = |(_, why): &&(u16, String)| why.starts_with("memberBytes ");
            said.iter().filter(is_looked).count()
        };
        // Whoever is alone has all of it.
        let alone = looked(&send(&repo, (0..20).map(|n| new(0, n)).collect()));
        assert!((2..10).contains(&alone), "{alone}");
        // Those who come later have their share of as much again.
        let mut request: Vec<_> = (0..20).map(|n| new(0, n)).collect();
        request.extend((0..20).map(|n| new(2, n)));
        request.extend((0..20).map(|n| new(3, n)));
        request.push(new(1, 0));
        let said = send(&repo, request);
        assert_eq!(said[60].0, 200, "{}", said[60].1);
        let counts = [0, 20, 40].map(|at| looked(&said[at..at + 20]));
        assert_eq!(counts[0], alone);
        assert!(counts[1] > 0 && counts[2] > 0, "{counts:?}");
        assert!(counts[1] + counts[2] <= alone, "{counts:?}");
        // Now that somebody names it, its size is known.
        assert_eq!(looked(&send(&repo, vec![new(0, 0), new(2, 0)])), 2);
        assert_eq!(statuses(&repo, vec![late, new(3, 0)]), [200; 2]);
    }

    #[test]
    fn what_members_take_up_is_the_same_when_all_is_counted_again() {
        let [a, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let mut seed = 7_u64;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 20) as usize % n
        };
        let (mut refused, mut failed) = (0, 0);
        // How many are refused is up to the keys, too, which are others every time.
        for n in 0..40 {
            if n >= 4 && refused > 5 {
                break;
            }
            let dir = tempfile::tempdir().unwrap();
            let mut repo = with_members(dir.path(), &[("a", &a), ("b", &b)]);
            let mut pool: Vec<_> = [1, 9_000, 20_000, 1 << 17]
                .iter()
                .map(|n| blob(&"YWJj".repeat(*n)))
                .collect();
            for _ in 0..6 {
                let parts: Vec<_> = (0..3).map(|_| (next(4), 1 + next(5))).collect();
                let parts: Vec<_> = parts.iter().map(|&(i, n)| (&*pool[i].1, n)).collect();
                let whole = in_parts(&parts);
                pool.push(whole);
            }
            let mut objects: Vec<_> = pool.iter().map(|(o, _)| o.clone()).collect();
            for n in 0..24 {
                let names = [next(pool.len()), next(pool.len())].map(|i| &*pool[i].1);
                let (who, key) = [("a", &a), ("b", &b)][next(2)];
                objects.push(change("edit_file", who, n, names, key));
            }
            for _ in 0..24 {
                let room = (next(2) == 0).then(|| next(1 << 20) as u64);
                let before = [&a, &b].map(|k| lock(&repo.usage).of(&public(k))[0]);
                if let Some(room) = room {
                    leave_room(&repo, "a", &a, room);
                }
                let added = lock(&repo.usage).of(&public(&a))[0] - before[0];
                let mut request = Vec::new();
                for _ in 0..1 + next(6) {
                    let object = &objects[next(objects.len())];
                    if !request.contains(object) {
                        request.push(object.clone());
                    }
                }
                let shards = std::fs::read_dir(repo.store.root().join("objects")).unwrap();
                let mut closed: Vec<_> = shards.map(|s| s.unwrap().path()).collect();
                closed.retain(|_| next(2) == 0);
                closed.push(repo.store.root().join("objects"));
                closed.retain(|_| room.is_none() && next(2) == 0);
                closed.iter().for_each(|d| set_mode(d, 0o500));
                let said = repo.store_all(&root(), request);
                closed.iter().for_each(|d| set_mode(d, 0o700));
                match said {
                    Ok(said) => {
                        refused += said.iter().filter(|v| matches!(v, Some(Err(_)))).count()
                    }
                    Err(_) => failed += 1,
                }
                if added > 0 {
                    lock(&repo.usage).give_room(&public(&a), added);
                }
                let now = [&a, &b].map(|k| lock(&repo.usage).of(&public(k)));
                let store = ObjectStore::new(dir.path()).with_roots(repo.roots.clone());
                let new = Repo::new(store, repo.roots.clone(), Decided::default()).unwrap();
                new.count_usage().unwrap();
                assert_eq!([&a, &b].map(|k| lock(&new.usage).of(&public(k))), now);
                if next(4) == 0 {
                    repo = new;
                }
            }
        }
        assert!(refused > 5, "{refused}");
        // Root may write everywhere.
        let dir = tempfile::tempdir().unwrap();
        set_mode(dir.path(), 0o500);
        let is_root = std::fs::write(dir.path().join("x"), "").is_ok();
        assert!(failed > 5 || is_root, "{failed}");
    }

    #[test]
    fn who_has_too_much_from_before_keeps_nobody_else_from_writing() {
        let [a, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let made = with_members(dir.path(), &[("a", &a), ("b", &b)]);
        let (part, part_oid) = blob(&"YWJj".repeat(21_845));
        made.store.put(&part).unwrap();
        for n in 0..5 {
            let (whole, oid) = in_parts(&[(&part_oid, 1700 + n)]);
            made.store.put(&whole).unwrap();
            made.store
                .put(&change("put_file", "a", n as u32, [&oid, ""], &a))
                .unwrap();
        }
        let repo = again(made);
        assert!(lock(&repo.usage).of(&public(&a))[0] > MEMBER_BYTES);
        let (other, other_oid) = blob("Yg==");
        let more = vec![
            other,
            edit("a", 9, &other_oid, "", &a),
            edit("b", 2, &other_oid, "", &b),
        ];
        assert_eq!(statuses(&repo, more), [200, 413, 200]);
        let fold = repo.reduce("main", &|| false).unwrap();
        assert_eq!(fold.result.unwrap().answer(None).status, 200);
    }

    #[test]
    fn nobody_can_fill_a_reduction_alone() {
        use avcs_reducer::Limit;
        const { assert!(MEMBER_BYTES < Limit::ObjectBytes.max()) };
        const { assert!(MEMBER_BYTES < Limit::ReadBytes.max()) };
        const { assert!(MEMBER_OPERATIONS < Limit::Operations.max()) };
    }

    #[test]
    fn a_state_is_not_the_same_while_a_redaction_waits() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let settled = repo.tag("main").unwrap();
        for _ in 0..2 {
            let mut unsettled = lock(&repo.unsettled);
            unsettled.count += 1;
            unsettled.writing = true;
            drop(unsettled);
            assert_ne!(repo.tag("main").unwrap(), settled);
            repo.redact().unwrap();
            assert_eq!(repo.tag("main").unwrap(), settled);
        }
        // A write that may let a redaction count is such a time, and no other one.
        let sender = Sender {
            actor: "root".into(),
            key: None,
        };
        let intent = json!({ "type": "intent", "title": "x" });
        repo.store_all(&sender, vec![intent.into()]).unwrap();
        assert_eq!(lock(&repo.unsettled).count, 2);
        let key = generate_keypair().unwrap();
        let blob = "blob_00000000000000000000000000000000";
        let redaction = json!({ "type": "redaction", "blobOid": blob, "reason": "r", "by": "a" });
        let dir = tempfile::tempdir().unwrap();
        let repo = with_admin(dir.path(), "a", &key);
        let verdicts = repo
            .store_all(&sender, vec![signed(redaction, &key)])
            .unwrap();
        assert!(matches!(verdicts[0], Some(Ok(_))), "{verdicts:?}");
        let unsettled = lock(&repo.unsettled);
        assert_eq!((unsettled.count, unsettled.writing), (1, false));
    }

    /// A repository where `a` is an admin and redacted a blob, which is not applied yet, with a
    /// revocation of `a` that is not stored. Returns the oid of the blob, too.
    fn with_redaction(dir: &std::path::Path) -> (Repo, Value, String, Keypair) {
        let [root, a] = [(); 2].map(|()| generate_keypair().unwrap());
        let roots = vec![public(&root)];
        let store = ObjectStore::new(dir).with_roots(roots.clone());
        store.init().unwrap();
        store.put(&member("a", &a, &root, None)).unwrap();
        let repo = Repo::new(store, roots, Decided::default()).unwrap();
        let blob = json!({ "type": "blob", "encoding": "utf8", "data": "secret" });
        let blob = Value::from_json(&blob.to_string()).unwrap();
        let blob = repo.store.put(&blob).unwrap();
        let redaction = json!({ "type": "redaction", "blobOid": blob, "reason": "r", "by": "a",
            "createdAt": "t" });
        repo.store.put(&signed(redaction, &a)).unwrap();
        (repo, member("a", &a, &root, Some("t")), blob, root)
    }

    fn member(who: &str, key: &Keypair, root: &Keypair, revoked: Option<&str>) -> Value {
        let mut m = json!({ "type": "membership", "actorId": who, "publicKey": key.public_key,
            "role": "admin", "issuedBy": "root", "createdAt": "t" });
        if let Some(at) = revoked {
            m["revokedAt"] = at.into();
        }
        signed(m, root)
    }

    fn is_evicted(repo: &Repo, blob: &str) -> bool {
        let blob = repo.store.get(blob).unwrap();
        blob.get("redacted").is_some()
    }

    #[test]
    fn redactions_go_by_the_members_of_now() {
        let dir = tempfile::tempdir().unwrap();
        let (repo, revocation, blob, _) = with_redaction(dir.path());
        let mut loads = 0;
        let done = repo.redact_after(|| {
            loads += 1;
            if loads == 1 {
                repo.store.put(&revocation).unwrap();
                assert_eq!(repo.members().unwrap().revoked.len(), 1);
            }
        });
        let done = done.unwrap();
        assert_eq!((loads, done.applied, done.refused.len()), (2, 0, 1));
        assert!(!is_evicted(&repo, &blob));
        assert_eq!(repo.members().unwrap().revoked.len(), 1);
    }

    #[test]
    fn redactions_need_the_whole_list_of_members() {
        let dir = tempfile::tempdir().unwrap();
        let (repo, revocation, blob, _) = with_redaction(dir.path());
        let oid = repo.store.put(&revocation).unwrap();
        repo.members().unwrap();
        let shard = std::fs::read_dir(repo.store.root().join("objects")).unwrap();
        let mut files = shard.map(|s| s.unwrap().path().join(format!("{oid}.json")));
        let file = files.find(|f| f.exists()).unwrap();
        let bytes = std::fs::read(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        let failed = repo.redact().unwrap_err();
        assert!(matches!(failed.error, StoreError::Corrupt { .. }));
        assert_eq!(failed.kind, Kind::Membership);
        assert!(!is_evicted(&repo, &blob));
        repo.members().unwrap_err();
        std::fs::write(&file, &bytes).unwrap();
        assert_eq!(repo.redact().unwrap().refused.len(), 1);
        assert_eq!(repo.members().unwrap().revoked.len(), 1);
    }

    #[test]
    fn a_redaction_tells_what_is_wrong_with_the_members() {
        use std::os::unix::fs::PermissionsExt;
        let file_of = |repo: &Repo, oid: &str| {
            let shards = std::fs::read_dir(repo.store.root().join("objects")).unwrap();
            let mut files = shards.map(|s| s.unwrap().path().join(format!("{oid}.json")));
            files.find(|f| f.exists()).unwrap()
        };
        // Before the list is read, and after it.
        for at in [0, 1] {
            for (is_damaged, kind) in [(true, Kind::Membership), (false, Kind::Check)] {
                let dir = tempfile::tempdir().unwrap();
                let (repo, revocation, blob, _) = with_redaction(dir.path());
                let spoil = || {
                    let oid = repo.store.put(&revocation).unwrap();
                    let file = file_of(&repo, &oid);
                    match is_damaged {
                        true => std::fs::write(&file, "{").unwrap(),
                        false => {
                            let nobody = std::fs::Permissions::from_mode(0o000);
                            std::fs::set_permissions(&file, nobody).unwrap();
                        }
                    }
                };
                if at == 0 {
                    spoil();
                }
                let mut loads = 0;
                let failed = repo.redact_after(|| {
                    loads += 1;
                    if loads == at {
                        spoil();
                    }
                });
                assert_eq!(failed.unwrap_err().kind, kind, "{at}, {is_damaged}");
                assert_eq!(loads, 1);
                assert!(!is_evicted(&repo, &blob));
            }
        }
    }

    #[test]
    fn nobody_waits_while_the_members_are_read_unless_they_keep_changing() {
        let dir = tempfile::tempdir().unwrap();
        let (repo, _, blob, root) = with_redaction(dir.path());
        let mut loads = 0;
        let done = repo.redact_after(|| {
            loads += 1;
            // Who sent a request can be told in any case.
            assert!(repo.members.try_lock().is_ok());
            let is_last = loads > ROSTER_ATTEMPTS;
            assert_eq!(repo.writing.try_lock().is_err(), is_last);
            if !is_last {
                let key = generate_keypair().unwrap();
                let more = member(&format!("m{loads}"), &key, &root, None);
                repo.store.put(&more).unwrap();
            }
        });
        assert_eq!((done.unwrap().applied, loads), (1, ROSTER_ATTEMPTS + 1));
        assert!(is_evicted(&repo, &blob));
        // Another program goes on with it.
        let failed = repo.redact_after(|| {
            let key = generate_keypair().unwrap();
            repo.store.put(&member("n", &key, &root, None)).unwrap();
        });
        let failed = failed.unwrap_err();
        assert!(matches!(failed.error, StoreError::LockTimeout(_)));
        assert!(repo.writing.try_lock().is_ok());
        repo.members().unwrap();
    }
}
