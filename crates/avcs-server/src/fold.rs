//! `GET /reduced`: the state of a view, for those who do not keep a copy of the repository.
//!
//! The reduction itself is the business of `avcs-repo`. Here is what one may cost, what is kept of
//! it, and how it is told, in the form that the reference implementation has.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use avcs_core::{base64, sha256_hex};
use avcs_reducer::policy::MATERIALIZER_VERSION;
use avcs_reducer::{Conflict, FileConflict, ReduceError};
use avcs_repo::{Absent, Fold, FoldOptions, RepoError, fold_view_until};
use avcs_store::StoreError;
use axum::body::Bytes;
use serde::Serialize;
use serde_json::json;

use crate::answer::Answer;
use crate::limits::{
    FOLD_AGAIN, FOLD_SPARE, FOLDS_KEPT_BYTES, FOLDS_WAITING, NOTICES, REDUCED_BYTES, REDUCED_TREE,
};
use crate::line::Line;
use crate::repo::{Repo, lock};

/// Goes into every tag. To be changed when the same objects give another answer than before, as
/// after an update of the crates that reduce them.
const RULES: u32 = 5;
/// How often a view is reduced again because the repository changed meanwhile.
const ATTEMPTS: usize = 3;

/// What an answer rests on.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Tag {
    /// For the `ETag` header: the same as long as the answer is the same.
    pub etag: String,
    /// The position in the log, as `/sync` counts it.
    cursor: usize,
}

/// The state of a view, ready to be sent.
#[derive(Debug)]
pub(crate) struct Reduced {
    pub etag: String,
    body: Bytes,
    /// The contents that a merge produced, and that are in no store.
    synth: BTreeMap<String, Vec<u8>>,
}

/// The answer to `GET /reduced`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Body<'a> {
    view: &'a str,
    cursor: usize,
    materializer: &'a str,
    tree_hash: &'a str,
    statuses: BTreeMap<&'a str, String>,
    head_ops: &'a [String],
    conflicts: &'a [Conflict],
    file_conflicts: &'a [FileConflict],
    blocked_reasons: &'a BTreeMap<String, String>,
    untrusted_evidence: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    tree: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    synth: Option<Vec<&'a String>>,
    tree_omitted: bool,
    /// Only here, and only if there is any: why files may be missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    unknown_operations: Option<Notice<UnknownOperation<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    absent_elsewhere: Option<Notice<AbsentObject<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    missing_contents: Option<Notice<MissingContent<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    overlong_operations: Option<Notice<&'a String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_operations: Option<Notice<&'a String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    malformed_objects: Option<Notice<&'a String>>,
    /// Only if it is false: then everything was taken at its word.
    #[serde(skip_serializing_if = "Clone::clone")]
    governed: bool,
}

/// How many there are, and the first of them.
#[derive(Serialize)]
struct Notice<T> {
    count: usize,
    first: Vec<T>,
}

impl<T> Notice<T> {
    fn of(count: usize, all: impl Iterator<Item = T>) -> Option<Self> {
        let first = all.take(NOTICES).collect();
        (count > 0).then_some(Self { count, first })
    }
}

#[derive(Serialize)]
struct UnknownOperation<'a> {
    oid: &'a str,
    kind: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AbsentObject<'a> {
    oid: &'a str,
    named_by: &'a str,
}

#[derive(Serialize)]
struct MissingContent<'a> {
    operation: &'a str,
    oid: &'a str,
}

/// The operations that wait for another operation, and not for anything else that is told: how many
/// there are, and those of them that can be named.
fn waiting(fold: &Fold) -> (usize, Vec<&String>) {
    let missing = fold.missing.iter().map(|m| &m.operation);
    let told: HashSet<_> = missing
        .chain(fold.unknown.iter().map(|u| &u.operation))
        .chain(&fold.overlong.first)
        .collect();
    let pending = fold.pending.iter();
    let mut pending: Vec<_> = pending.filter(|oid| !told.contains(oid)).collect();
    // Some that are too long are only counted. Then nobody can tell which ones those are.
    let unnamed = fold.overlong.count - fold.overlong.first.len();
    let count = pending.len().saturating_sub(unnamed);
    if unnamed > 0 {
        pending.clear();
    }
    (count, pending)
}

/// The name of a kind, of which whoever made it chose the length.
fn short(kind: &str) -> String {
    kind.chars().take(64).collect()
}

/// Grows up to a size, and fails then.
struct Bounded {
    bytes: Vec<u8>,
    max: usize,
}

impl io::Write for Bounded {
    fn write(&mut self, more: &[u8]) -> io::Result<usize> {
        if self.bytes.len() + more.len() > self.max {
            return Err(io::Error::other("too large"));
        }
        self.bytes.extend_from_slice(more);
        Ok(more.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Reduced {
    fn new(view: &str, tag: &Tag, fold: Fold, max: usize) -> Result<Self, Answer> {
        let (waiting, pending) = waiting(&fold);
        let r = &fold.reduction;
        let has_room = r.tree.len() <= REDUCED_TREE;
        let statuses = r.statuses.iter();
        let unknown = fold.unknown.iter().map(|u| UnknownOperation {
            oid: &u.operation,
            kind: short(&u.kind),
        });
        let elsewhere = &fold.absent_elsewhere;
        let absent = elsewhere.first.iter();
        let absent = absent.map(|Absent { named_by, oid }| AbsentObject { oid, named_by });
        let missing = fold.missing.iter().map(|m| MissingContent {
            operation: &m.operation,
            oid: &m.blob,
        });
        let (malformed, overlong) = (&fold.malformed, &fold.overlong);
        let body = Body {
            view,
            cursor: tag.cursor,
            materializer: MATERIALIZER_VERSION,
            tree_hash: &r.tree_hash,
            statuses: statuses.map(|(k, v)| (&**k, v.to_string())).collect(),
            head_ops: &r.head_ops,
            conflicts: &r.conflicts,
            file_conflicts: &fold.file_conflicts,
            blocked_reasons: &r.blocked_reasons,
            untrusted_evidence: fold.untrusted,
            tree: has_room.then_some(&r.tree),
            synth: has_room.then(|| r.synth_blobs.keys().collect()),
            tree_omitted: !has_room,
            unknown_operations: Notice::of(fold.unknown.len(), unknown),
            absent_elsewhere: Notice::of(elsewhere.count, absent),
            missing_contents: Notice::of(fold.missing.len(), missing),
            overlong_operations: Notice::of(overlong.count, overlong.first.iter()),
            pending_operations: Notice::of(waiting, pending.iter().copied()),
            malformed_objects: Notice::of(malformed.count, malformed.first.iter()),
            governed: fold.governed,
        };
        let mut text = Bounded {
            bytes: Vec::new(),
            max,
        };
        serde_json::to_writer(&mut text, &body)
            .map_err(|_| too_much("reduced_bytes", max as u64))?;
        Ok(Self {
            etag: tag.etag.clone(),
            body: text.bytes.into(),
            synth: fold.reduction.synth_blobs,
        })
    }

    /// What a repository without objects has: the view `main`, with nothing in it.
    pub fn empty(view: &str) -> Result<Self, Answer> {
        if view != "main" {
            return Err(no_such_view(view));
        }
        let body = json!({
            "view": view, "cursor": 0, "materializer": MATERIALIZER_VERSION,
            "treeHash": sha256_hex("{}"), "statuses": {}, "headOps": [], "conflicts": [],
            "fileConflicts": [], "blockedReasons": {}, "untrustedEvidence": 0, "tree": {},
            "synth": [], "treeOmitted": false,
        });
        let body = body.to_string();
        Ok(Self {
            etag: etag(&body),
            body: body.into(),
            synth: BTreeMap::new(),
        })
    }

    /// `GET /reduced`, for somebody who has the answer with the tag `known`.
    pub fn answer(&self, known: Option<&str>) -> Answer {
        if known == Some(&self.etag) {
            return not_modified(&self.etag);
        }
        Answer {
            status: 200,
            body: self.body.clone(),
            retry_after: None,
            etag: Some(self.etag.clone()),
            fault: None,
        }
    }

    /// How many bytes [`blob`](Self::blob) takes at most.
    pub fn blob_bytes(&self, oid: &str) -> usize {
        let content = self.synth.get(oid).map_or(0, Vec::len);
        content.div_ceil(3) * 4 + 256
    }

    /// `GET /reduced/blob/:oid`, for somebody who read the answer with the tag `known`.
    pub fn blob(&self, oid: &str, view: &str, known: Option<&str>) -> Answer {
        let etag = Some(self.etag.clone());
        if known.is_some_and(|known| known != self.etag) {
            let error = "reduction changed — re-read /reduced";
            let body = json!({ "error": error, "etag": self.etag });
            return Answer {
                status: 412,
                etag,
                ..Answer::ok(body)
            };
        }
        let answer = match self.synth.get(oid) {
            Some(bytes) => {
                // An oid needs no escapes, nor does base64.
                let data = base64::encode(bytes);
                Answer::text(format!(
                    r#"{{"oid":"{oid}","data":"{data}","encoding":"base64"}}"#
                ))
            }
            None => {
                let error = "not a synthetic blob of this view's current reduction";
                let body = json!({ "error": error, "oid": oid, "view": view });
                Answer {
                    status: 404,
                    ..Answer::ok(body)
                }
            }
        };
        Answer { etag, ..answer }
    }

    fn bytes(&self) -> usize {
        self.body.len() + self.synth.values().map(Vec::len).sum::<usize>()
    }
}

/// The client has the answer with this tag already.
pub(crate) fn not_modified(etag: &str) -> Answer {
    Answer {
        status: 304,
        body: Bytes::new(),
        retry_after: None,
        etag: Some(etag.to_owned()),
        fault: None,
    }
}

fn etag(of: &str) -> String {
    format!("\"{}\"", &sha256_hex(of)[..32])
}

fn no_such_view(view: &str) -> Answer {
    Answer::error(404, format!("no such view: {view}"))
}

/// Why there is no answer, by a `code` for programs.
fn refusal(status: u16, code: &str, reason: &str) -> Answer {
    Answer {
        status,
        ..Answer::ok(json!({ "error": reason, "code": code }))
    }
}

fn too_much(limit: &str, max: u64) -> Answer {
    let reason = format!("this view is too large to be reduced here: {limit} exceeds {max}");
    Answer {
        status: 422,
        ..Answer::ok(json!({ "error": reason, "code": "too_much", "limit": limit, "max": max }))
    }
}

/// The view was given up, or is not tried for now.
pub(crate) fn stopped(again: Duration) -> Answer {
    let reason = "reducing this view takes too long";
    Answer {
        retry_after: Some(again.as_secs().max(1)),
        ..refusal(503, "stopped", reason)
    }
}

/// What to answer instead of a state. Whom it is about, and which file, is for the log only.
fn refused(view: &str, e: &RepoError) -> Answer {
    if let Some(limit) = e.limit() {
        return too_much(limit.name(), limit.max());
    }
    match e {
        RepoError::NoSuchView(_) => no_such_view(view),
        e if e.is_stopped() => stopped(FOLD_AGAIN),
        // Whether the content is not here, is another one or could not be read.
        RepoError::Content { source, .. }
            if !matches!(**source, RepoError::Store(StoreError::NotFound(_))) =>
        {
            refused(view, source)
        }
        RepoError::Incomplete(_) | RepoError::Content { .. } => refusal(
            409,
            "incomplete",
            "something that a protected head was built on has not arrived",
        ),
        RepoError::Reduce(ReduceError::UnknownKind { .. }) => refusal(
            422,
            "unknown_kind",
            "this view rests on an operation that this version does not know",
        ),
        RepoError::Malformed { .. } | RepoError::Mismatch(_) | RepoError::Reduce(_) => refusal(
            422,
            "malformed",
            "an object that this view needs cannot be used",
        ),
        RepoError::Store(StoreError::LockTimeout(_))
        | RepoError::Unsettled
        | RepoError::LockLost(_) => Answer::again(503, "the repository is busy", 5),
        _ => Answer::error(500, "the repository could not be read or written"),
    }
}

/// Whether it may be over the next time although nothing was written.
fn may_pass(e: &RepoError) -> bool {
    match e {
        // It changes the log when it arrives.
        RepoError::Content { source, .. } => {
            !matches!(**source, RepoError::Store(StoreError::NotFound(_))) && may_pass(source)
        }
        RepoError::Store(_) | RepoError::Unsettled | RepoError::LockLost(_) => true,
        _ => false,
    }
}

/// What came of a reduction.
#[derive(Debug, Clone)]
pub(crate) struct Outcome {
    tag: Tag,
    /// Whether it holds for as long as the tag is the same.
    keep: bool,
    /// Whether it was given up, although it had all the time that there is.
    pub stopped: bool,
    pub result: Result<Arc<Reduced>, Answer>,
    /// For the log, with the level of each.
    notes: Vec<(&'static str, String)>,
}

impl Repo {
    /// What the state of `view` rests on now, or an answer if there is no such view.
    pub(crate) fn tag(&self, view: &str) -> Result<Tag, Answer> {
        // The log before `unsettled`: that is set before the log grows by what it is about.
        let cursor = self.store.read_obj_log_lines()?.len();
        let mut refs = self.store.list_refs()?;
        if view != "main" && !refs.contains_key(&format!("view:{view}")) {
            return Err(no_such_view(view));
        }
        // These say nothing about a view, and there is no end of them.
        refs.retain(|name, _| !name.starts_with("integration:") && !name.starts_with("git:"));
        let of = json!({
            "v": 1, "view": view, "cursor": cursor, "materializer": MATERIALIZER_VERSION,
            "treeMaxEntries": REDUCED_TREE, "refs": refs,
            "rules": RULES, "roots": self.root_keys(), "unsettled": self.unsettled(),
            "memberships": self.members()?.digest,
        });
        let etag = etag(&of.to_string());
        Ok(Tag { etag, cursor })
    }

    /// Reduce `view`, until `stop` says that it takes too long. Nobody is kept from writing
    /// meanwhile, so it is done again if the repository changed, but not without end. If there is
    /// no time for that, what was made before is the answer, and is not kept.
    pub(crate) fn reduce(&self, view: &str, stop: &dyn Fn() -> bool) -> Result<Outcome, Answer> {
        let mut last: Option<(Option<u64>, Outcome)> = None;
        for attempt in 1.. {
            // Before anything is read.
            let settled = self.settled();
            // There is nothing to be had without all that counts, so nobody waits for it.
            self.see_to_revocations()?;
            self.see_to_packs()?;
            let before = self.tag(view)?;
            let fold = fold_view_until(&self.store, view, &FoldOptions::default(), stop);
            // Again, as something may be gone since. The members are read again for this. So
            // whatever it says goes only with all revocations, and so does what was made before.
            self.see_to_revocations()?;
            // The same goes for all else that counts.
            self.see_to_packs()?;
            let stopped = fold.as_ref().is_err_and(RepoError::is_stopped);
            if stopped && let Some((settled, outcome)) = last {
                return Ok(self.finish(view, self.if_settled(settled, outcome)));
            }
            let after = self.tag(view)?;
            let is_same = before == after;
            let mut tag = before;
            if !is_same {
                // It may have some of what came meanwhile, so it is the state of neither.
                tag.etag = etag(&(tag.etag + &after.etag));
            }
            // What the disk or a lock did may be over the next time.
            let passes = fold.as_ref().is_err_and(may_pass);
            let notes = match &fold {
                Ok(fold) => notes_of(fold),
                Err(e) => why_not(e),
            };
            let result = match fold {
                Ok(fold) => Reduced::new(view, &tag, fold, REDUCED_BYTES).map(Arc::new),
                Err(e) => Err(refused(view, &e)),
            };
            let outcome = Outcome {
                tag,
                keep: is_same && !passes,
                stopped,
                result,
                notes,
            };
            if is_same || stopped {
                return Ok(self.finish(view, outcome));
            }
            let outcome = self.if_settled(settled, outcome);
            // One that is large is not held while another one is made.
            let size = outcome.result.as_ref().map_or(0, |r| r.bytes());
            if attempt == ATTEMPTS || size > FOLD_SPARE {
                return Ok(self.finish(view, outcome));
            }
            last = Some((settled, outcome));
        }
        unreachable!("the last attempt returns")
    }

    /// An outcome that is out of date by now, unless a redaction or a membership came since it
    /// was `settled`: it may hold what nobody should read any more, or count what does not count.
    fn if_settled(&self, settled: Option<u64>, outcome: Outcome) -> Outcome {
        if settled.is_some() && self.settled() == settled {
            return outcome;
        }
        Outcome {
            result: Err(Answer::again(503, "the repository changed meanwhile", 5)),
            notes: Vec::new(),
            ..outcome
        }
    }

    /// Write the notes to the log, if they are not the same as the last time.
    fn finish(&self, view: &str, mut outcome: Outcome) -> Outcome {
        let notes = std::mem::take(&mut outcome.notes);
        if outcome.result.is_err() && notes.is_empty() {
            return outcome;
        }
        if self.is_news(view, &notes) {
            for (level, note) in notes {
                crate::log(level, format_args!("{}: view {view}: {note}", self.name()));
            }
        }
        outcome
    }

    /// Whether the log did not say just this about `view` the last time. From now on it did.
    fn is_news(&self, view: &str, notes: &[(&'static str, String)]) -> bool {
        let digest = sha256_hex(format!("{notes:?}"));
        let old = lock(&self.told).insert(view.to_owned(), digest.clone());
        old != Some(digest)
    }
}

/// What to tell the operator about a state.
fn notes_of(fold: &Fold) -> Vec<(&'static str, String)> {
    let unknown = fold.unknown.iter();
    let unknown =
        unknown.map(|u| format!("{} has the unknown kind {:?}", u.operation, short(&u.kind)));
    let mut notes = crate::first(unknown);
    let elsewhere = &fold.absent_elsewhere;
    if let Some(first) = elsewhere.first.first() {
        let (oid, by, n) = (&first.oid, &first.named_by, elsewhere.count);
        notes.push(format!(
            "heads of other views rest on {n} objects that are not here or cannot be used, \
             such as {oid}, named by {by}"
        ));
    }
    if let Some(first) = fold.missing.first() {
        let (oid, by, n) = (&first.blob, &first.operation, fold.missing.len());
        notes.push(format!(
            "{n} operations lack a content, such as {by}: {oid}"
        ));
    }
    if let Some(first) = fold.overlong.first.first() {
        let n = fold.overlong.count;
        notes.push(format!(
            "{n} operations do not count and name too many others, so what was built on them \
             waits, such as on {first}"
        ));
    }
    let (n, pending) = waiting(fold);
    if n > 0 {
        let such = pending.first().map(|first| format!(", such as {first}"));
        let such = such.unwrap_or_default();
        notes.push(format!("{n} operations wait for another one{such}"));
    }
    if !fold.governed {
        notes.push("there are no members, so nothing is checked".into());
    }
    if let Some(first) = fold.malformed.first.first() {
        let n = fold.malformed.count;
        notes.push(format!("{n} objects are malformed, such as {first}"));
    }
    notes.into_iter().map(|note| ("warning", note)).collect()
}

/// What to tell the operator when there is no state. The keys come in the order of what there is too
/// much of. That is a hint where to look, and no proof that somebody did wrong.
fn why_not(e: &RepoError) -> Vec<(&'static str, String)> {
    let mut notes = vec![format!("it is not reduced: {e}")];
    if let RepoError::TooMuch { shares, .. } = e {
        notes.extend(crate::first(shares.iter().map(|s| {
            let (actor, key) = (&s.actor, &s.public_key);
            let (bytes, operations, deps) = (s.bytes, s.operations, s.deps);
            let revoked = if s.revoked { "revoked " } else { "" };
            format!(
                "{bytes} bytes, {operations} operations and {deps} names of what these were built \
                 on are signed by {actor} with the {revoked}key {key}"
            )
        })));
    }
    notes.into_iter().map(|note| ("error", note)).collect()
}

/// An outcome that is kept.
#[derive(Debug)]
struct Kept {
    repo: String,
    view: String,
    outcome: Outcome,
    /// When it was given up, if it was: then it is not tried again for a while, whatever is written.
    given_up: Option<Instant>,
}

/// The reductions of all repositories: one at a time, as each may take much memory.
#[derive(Debug)]
pub(crate) struct Folds {
    /// The oldest first, one for each view.
    kept: Mutex<Vec<Kept>>,
    pub line: Line,
}

impl Default for Folds {
    fn default() -> Self {
        Self {
            kept: Mutex::default(),
            line: Line::new(FOLDS_WAITING),
        }
    }
}

impl Folds {
    /// What is known about a view that has this tag now.
    pub fn find(&self, repo: &str, view: &str, tag: &Tag) -> Option<Result<Arc<Reduced>, Answer>> {
        let mut kept = lock(&self.kept);
        let at = kept.iter().position(|k| k.repo == repo && k.view == view)?;
        let found = kept.remove(at);
        let result = match found
            .given_up
            .map(|at| FOLD_AGAIN.checked_sub(at.elapsed()))
        {
            Some(Some(left)) => Err(stopped(left)),
            None if found.outcome.tag == *tag => found.outcome.result.clone(),
            // It is of no use any more, and may hold what was redacted since.
            _ => return None,
        };
        kept.push(found);
        Some(result)
    }

    /// Keep an outcome if it can be of use. The ones that nobody asked for the longest go.
    pub fn keep(&self, repo: &str, view: &str, outcome: &Outcome) {
        let mut kept = lock(&self.kept);
        kept.retain(|k| k.repo != repo || k.view != view);
        if !outcome.keep && !outcome.stopped {
            return;
        }
        kept.push(Kept {
            repo: repo.to_owned(),
            view: view.to_owned(),
            outcome: outcome.clone(),
            given_up: outcome.stopped.then(Instant::now),
        });
        let size = |k: &Kept| 1024 + k.outcome.result.as_ref().map_or(0, |r| r.bytes());
        let mut sum: usize = kept.iter().map(size).sum();
        while sum > FOLDS_KEPT_BYTES {
            sum -= size(&kept.remove(0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::Decided;
    use avcs_core::Value;
    use avcs_core::identity::{Keypair, PublicKey, generate_keypair, sign_message};
    use avcs_reducer::Limit;
    use avcs_repo::Share;
    use avcs_store::{Listed, ObjectStore};
    use serde_json::Value as Json;
    use std::cell::Cell;

    fn repo(dir: &std::path::Path) -> Repo {
        with_roots(dir, Vec::new())
    }

    fn with_roots(dir: &std::path::Path, roots: Vec<PublicKey>) -> Repo {
        let store = ObjectStore::new(dir).with_roots(roots.clone());
        store.init().unwrap();
        Repo::new(store, roots, Decided::default()).unwrap()
    }

    fn put(repo: &Repo, object: Json) -> String {
        repo.store.put(&object.into()).unwrap()
    }

    fn write(repo: &Repo, path: &str, kind: &str, deps: &[&str]) -> String {
        let content = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
        let blob = put(repo, content);
        let actor = json!({ "kind": "human", "id": "human:a" });
        put(
            repo,
            json!({ "type": "operation", "sessionOid": "s", "intentOid": "i", "actor": actor,
                "target": { "entityKind": "file", "entityId": path },
                "body": { "kind": kind, "path": path, "blobOid": blob },
                "causalDeps": deps, "declaredPurpose": "p", "lamport": 1, "createdAt": "t" }),
        )
    }

    fn protect(repo: &Repo, view: &str, ops: &[&str]) {
        let head = put(
            repo,
            json!({ "type": "checkpoint", "viewOid": "v", "headOps": ops, "treeHash": "h",
                "policyOid": "p", "materializerVersion": "m", "evidence": {},
                "status": "verified", "summary": "", "createdAt": "t" }),
        );
        repo.store.set_ref(&format!("head:{view}"), &head).unwrap();
    }

    fn json(answer: &Answer) -> Json {
        serde_json::from_slice(&answer.body).unwrap()
    }

    /// The refusal to reduce `main`.
    fn why(repo: &Repo) -> (u16, Json) {
        let answer = repo.reduce("main", &|| false).unwrap().result.unwrap_err();
        (answer.status, json(&answer)["code"].clone())
    }

    const ABSENT: &str = "operation_00000000000000000000000000000000";

    #[test]
    fn a_reduction_that_is_stopped_gives_no_answer_but_that() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        for i in 0..20 {
            write(&repo, &format!("{i}.txt"), "put_file", &[]);
        }
        let asked = Cell::new(0);
        let ask = |most: usize| {
            asked.set(0);
            let stop = || asked.replace(asked.get() + 1) >= most;
            repo.reduce("main", &stop).unwrap()
        };
        let whole = ask(usize::MAX).result.unwrap();
        let all = asked.get();
        assert!(all > 20);
        for most in 0..all {
            let outcome = ask(most);
            assert!(outcome.stopped);
            let answer = outcome.result.unwrap_err();
            assert_eq!(
                (answer.status, &json(&answer)["code"]),
                (503, &json!("stopped"))
            );
            assert_eq!(answer.retry_after, Some(FOLD_AGAIN.as_secs()));
        }
        assert_eq!(ask(all).result.unwrap().body, whole.body);
    }

    /// Reduce `main`, and `act` while the first reduction is at its end. There is no time for
    /// another one, unless `again`.
    fn while_writing(repo: &Repo, again: bool, act: impl Fn()) -> Outcome {
        let asked = Cell::new(0);
        let count = || {
            asked.set(asked.get() + 1);
            false
        };
        repo.reduce("main", &count).unwrap();
        let all = asked.replace(0);
        let stop = || {
            asked.set(asked.get() + 1);
            if asked.get() == all {
                act();
            }
            !again && asked.get() > all
        };
        repo.reduce("main", &stop).unwrap()
    }

    #[test]
    fn what_was_made_is_the_answer_if_there_is_no_time_for_another() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        write(&repo, "a", "put_file", &[]);
        let before = repo.tag("main").unwrap();
        let plain = repo.reduce("main", &|| false).unwrap().result.unwrap();
        let outcome = while_writing(&repo, false, || drop(write(&repo, "b", "put_file", &[])));
        // Another try would have its time, and nothing is kept.
        assert!(!outcome.stopped && !outcome.keep);
        let made = outcome.result.clone().unwrap();
        assert_eq!(made.body, plain.body);
        assert_eq!(json(&made.answer(None))["cursor"], before.cursor);
        // Nobody is told later that this is still the state.
        let after = repo.tag("main").unwrap();
        assert!(made.etag != before.etag && made.etag != after.etag);
        let folds = Folds::default();
        folds.keep("a/b", "main", &outcome);
        assert!(folds.find("a/b", "main", &after).is_none());
        // With time, it is what is there now.
        let outcome = while_writing(&repo, true, || drop(write(&repo, "c", "put_file", &[])));
        let made = outcome.result.unwrap();
        assert_eq!(
            json(&made.answer(None))["tree"].as_object().unwrap().len(),
            3
        );
        assert_eq!(made.etag, repo.tag("main").unwrap().etag);
        assert!(outcome.keep);
    }

    #[test]
    fn what_was_made_before_a_redaction_or_a_membership_is_no_answer() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        write(&repo, "a", "put_file", &[]);
        let n = Cell::new(0);
        let change = || {
            n.set(n.get() + 1);
            write(&repo, &format!("b{}", n.get()), "put_file", &[]);
        };
        let is_refused = |outcome: Outcome| {
            assert!(!outcome.stopped && !outcome.keep);
            let refused = outcome.result.unwrap_err();
            assert_eq!((refused.status, refused.retry_after), (503, Some(5)));
        };
        // Whether it is done by then or not.
        for ends in [true, false] {
            is_refused(while_writing(&repo, false, || {
                repo.unsettle(true);
                change();
                if ends {
                    repo.unsettle(false);
                }
            }));
        }
        // Or it had begun before, and ends meanwhile.
        is_refused(while_writing(&repo, false, || {
            change();
            repo.unsettle(false);
        }));
        change();
        assert!(while_writing(&repo, false, change).result.is_ok());
    }

    #[test]
    fn what_was_made_by_other_members_is_no_answer() {
        let dir = tempfile::tempdir().unwrap();
        let root = generate_keypair().unwrap();
        let root = PublicKey::from_pem(&root.public_key).unwrap();
        let repo = with_roots(dir.path(), vec![root]);
        write(&repo, "a", "put_file", &[]);
        let member = |n: u32| json!({ "type": "membership", "actorId": format!("human:{n}") });
        // Whether the log tells of them or only a look does.
        for n in 0..4 {
            let outcome = while_writing(&repo, false, || {
                let path = repo.store.root().join("objlog");
                let log = std::fs::read(&path).unwrap();
                put(&repo, member(n));
                if n % 2 == 1 {
                    std::fs::write(&path, log).unwrap();
                }
                repo.look_at_members("r").unwrap();
            });
            assert!(!outcome.stopped && !outcome.keep);
            assert_eq!(outcome.result.unwrap_err().status, 503, "{n}");
            assert!(while_writing(&repo, false, || ()).result.is_ok());
        }
    }

    /// A repository with a revocation, which is in no pack, and a pack with something else.
    fn with_revocation_and_pack(dir: &std::path::Path, root: &Keypair) -> Repo {
        let key = PublicKey::from_pem(&root.public_key).unwrap();
        let store = ObjectStore::new(dir).with_roots([key]);
        store.init().unwrap();
        let intent = json!({ "type": "intent", "title": "x", "createdAt": "t" });
        store.put(&intent.into()).unwrap();
        assert_eq!(store.pack().unwrap(), 1);
        let mut end = json!({ "type": "membership", "actorId": "human:g", "role": "admin",
            "publicKey": generate_keypair().unwrap().public_key, "issuedBy": "root",
            "createdAt": "t", "revokedAt": "u" });
        let oid = store.put(&end.clone().into()).unwrap();
        let sig = sign_message(&root.private_key, &oid).unwrap();
        end["sig"] = json!({ "keyId": "root", "alg": "ed25519", "sig": sig });
        store.put(&end.into()).unwrap();
        let repo = Repo::new(store, vec![key], Decided::default()).unwrap();
        // Then the end of the log does not have the memberships read again.
        for n in 0..5 {
            write(&repo, &format!("{n}.txt"), "put_file", &[]);
        }
        repo
    }

    /// The files of the revocation, or some of those of the pack.
    fn files_of(repo: &Repo, what: &str) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut found = Vec::new();
        let mut dirs = ["objects", "packs"]
            .map(|d| repo.store.root().join(d))
            .to_vec();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let bytes = std::fs::read(&path).unwrap();
                let is_it = match what {
                    "revocation" => bytes.windows(9).any(|w| w == b"revokedAt"),
                    kinds => path
                        .extension()
                        .is_some_and(|e| kinds.split(" and ").any(|kind| e == kind)),
                };
                if is_it {
                    found.push((path, bytes));
                }
            }
        }
        found
    }

    #[test]
    fn a_view_is_reduced_with_all_that_counts_from_begin_to_end() {
        for what in ["revocation", "idx", "pack and idx", "pack"] {
            let dir = tempfile::tempdir().unwrap();
            let root = generate_keypair().unwrap();
            let repo = with_revocation_and_pack(dir.path(), &root);
            let files = files_of(&repo, what);
            assert_eq!(files.len(), if what == "pack and idx" { 2 } else { 1 });
            let lose = || {
                for (path, _) in &files {
                    std::fs::remove_file(path).unwrap();
                }
            };
            let asked = Cell::new(0);
            // Loses the files when it is asked for the `at`th time.
            let reduce = |at: usize| {
                asked.set(0);
                let stop = || {
                    asked.set(asked.get() + 1);
                    if asked.get() == at {
                        lose();
                    }
                    false
                };
                repo.reduce("main", &stop)
            };
            let restore = || {
                for (path, bytes) in &files {
                    std::fs::write(path, bytes).unwrap();
                }
            };
            assert!(reduce(0).unwrap().result.is_ok(), "{what}");
            let all = asked.get();
            assert!(all > 0);

            // At its end, when all was read.
            assert_eq!(reduce(all).unwrap_err().status, 500, "{what}");
            assert_eq!(asked.get(), all, "{what}");
            // It does not even begin without them, also when there is something new.
            write(&repo, "new.txt", "put_file", &[]);
            for _ in 0..2 {
                assert_eq!(reduce(0).unwrap_err().status, 500, "{what}");
                assert_eq!(asked.get(), 0, "{what}");
            }
            restore();
            // The store may remember that the index did not fit, until it is opened again.
            let again = (what == "pack").then(|| {
                let key = PublicKey::from_pem(&root.public_key).unwrap();
                with_roots(dir.path(), vec![key])
            });
            let outcome = again.as_ref().unwrap_or(&repo).reduce("main", &|| false);
            assert!(outcome.unwrap().result.is_ok(), "{what}");
        }
    }

    #[test]
    fn the_log_says_the_same_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let op = write(&repo, "a", &"x".repeat(1000), &[]);
        let fold = || fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let notes = notes_of(&fold().unwrap());
        assert!(notes[0].1.contains(&op) && notes[0].1.len() < 200);
        repo.reduce("main", &|| false).unwrap();
        assert!(!repo.is_news("main", &notes) && repo.is_news("other", &notes));
        write(&repo, "b", "put_file", &[]);
        assert_eq!(notes_of(&fold().unwrap()), notes);
        write(&repo, "c", "put_file", &[ABSENT]);
        assert_ne!(notes_of(&fold().unwrap()), notes);
        repo.reduce("main", &|| false).unwrap();
        assert!(repo.is_news("main", &notes));
    }

    #[test]
    fn a_view_that_took_too_long_is_not_tried_again_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        write(&repo, "a", "put_file", &[]);
        let folds = Folds::default();
        folds.keep("a/b", "main", &repo.reduce("main", &|| true).unwrap());
        // Also when something was written.
        write(&repo, "b", "put_file", &[]);
        let tag = repo.tag("main").unwrap();
        let answer = folds.find("a/b", "main", &tag).unwrap().unwrap_err();
        assert_eq!(answer.status, 503);
        assert!(answer.retry_after.unwrap() > FOLD_AGAIN.as_secs() - 60);
        assert!(folds.find("a/c", "main", &tag).is_none());
        assert!(folds.find("a/b", "other", &tag).is_none());
        lock(&folds.kept)[0].given_up = Instant::now().checked_sub(FOLD_AGAIN);
        assert!(folds.find("a/b", "main", &tag).is_none());
    }

    #[test]
    fn an_outcome_is_kept_while_nothing_changes() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        write(&repo, "a", "put_file", &[]);
        let folds = Folds::default();
        let tag = repo.tag("main").unwrap();
        let outcome = repo.reduce("main", &|| false).unwrap();
        folds.keep("a/b", "main", &outcome);
        let same = folds.find("a/b", "main", &tag).unwrap().unwrap();
        assert!(Arc::ptr_eq(&same, &outcome.result.unwrap()));
        repo.store.set_ref("integration:main:1", ABSENT).unwrap();
        assert_eq!(repo.tag("main").unwrap(), tag);
        for change in [
            &(|| drop(write(&repo, "b", "put_file", &[]))) as &dyn Fn(),
            &|| repo.store.set_ref("policy", ABSENT).unwrap(),
        ] {
            let before = repo.tag("main").unwrap();
            change();
            assert_ne!(repo.tag("main").unwrap(), before);
        }
        // What is out of date is dropped, as it may hold what was redacted since.
        assert!(
            folds
                .find("a/b", "main", &repo.tag("main").unwrap())
                .is_none()
        );
        assert!(lock(&folds.kept).is_empty());
    }

    #[test]
    fn only_so_much_is_kept() {
        let folds = Folds::default();
        let tag = Tag {
            etag: "x".into(),
            cursor: 0,
        };
        let third = vec![0; FOLDS_KEPT_BYTES / 3];
        for view in ["a", "b", "c"] {
            let reduced = Reduced {
                etag: "x".into(),
                body: third.clone().into(),
                synth: BTreeMap::new(),
            };
            let outcome = Outcome {
                tag: tag.clone(),
                keep: true,
                stopped: false,
                result: Ok(Arc::new(reduced)),
                notes: Vec::new(),
            };
            folds.keep("a/b", view, &outcome);
            // Used, so that it stays longer than the next one.
            assert!(folds.find("a/b", "a", &tag).is_some());
        }
        assert!(folds.find("a/b", "b", &tag).is_none());
        assert!(folds.find("a/b", "c", &tag).is_some());
    }

    #[test]
    fn an_answer_that_would_be_too_large_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        write(&repo, "a", "put_file", &[]);
        let fold = || fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let tag = repo.tag("main").unwrap();
        let new = |max| Reduced::new("main", &tag, fold().unwrap(), max);
        let size = new(REDUCED_BYTES).unwrap().body.len();
        assert!(new(size).is_ok());
        let answer = new(size - 1).unwrap_err();
        assert_eq!(answer.status, 422);
        assert_eq!(json(&answer)["limit"], "reduced_bytes");
    }

    #[test]
    fn what_is_missing_or_malformed_is_no_state() {
        let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
        let [absent, unknown, malformed] = dirs.each_ref().map(|d| repo(d.path()));
        protect(&absent, "main", &[ABSENT]);
        assert_eq!(why(&absent), (409, json!("incomplete")));
        let op = write(&unknown, "a", "move_lines", &[]);
        protect(&unknown, "main", &[&op]);
        assert_eq!(why(&unknown), (422, json!("unknown_kind")));
        let policy = put(&malformed, json!({ "type": "policy", "rules": 1 }));
        malformed.store.set_ref("policy", &policy).unwrap();
        assert_eq!(why(&malformed), (422, json!("malformed")));
    }

    #[test]
    fn why_a_content_cannot_be_had_is_told() {
        let of = |source: RepoError| RepoError::Content {
            operation: "SECRET".into(),
            source: source.into(),
        };
        let io = StoreError::Io {
            path: "SECRET".into(),
            source: io::Error::other("SECRET"),
        };
        let cases = [
            (
                StoreError::NotFound("SECRET".into()).into(),
                409,
                json!("incomplete"),
                false,
            ),
            (
                RepoError::Mismatch("SECRET".into()),
                422,
                json!("malformed"),
                false,
            ),
            (io.into(), 500, Json::Null, true),
        ];
        for (source, status, code, passes) in cases {
            let e = of(source);
            let answer = refused("main", &e);
            assert_eq!(
                (answer.status, &json(&answer)["code"]),
                (status, &code),
                "{e}"
            );
            assert!(!json(&answer).to_string().contains("SECRET"));
            assert_eq!(may_pass(&e), passes, "{e}");
        }
    }

    #[test]
    fn a_refusal_names_no_member_and_no_file() {
        let secret = "SECRET";
        let too_much = ReduceError::LimitExceeded {
            limit: Limit::ObjectBytes,
            max: Limit::ObjectBytes.max(),
            actual: u64::MAX,
        };
        let share = Share {
            actor: secret.into(),
            public_key: secret.into(),
            revoked: false,
            bytes: 1,
            operations: 1,
            deps: 1,
        };
        let absent = Absent {
            named_by: secret.into(),
            oid: secret.into(),
        };
        let errors = [
            RepoError::TooMuch {
                source: too_much,
                shares: vec![share],
            },
            RepoError::Incomplete([absent].into_iter().collect()),
            RepoError::Malformed {
                oid: secret.into(),
                reason: secret.into(),
            },
            RepoError::Reduce(ReduceError::Stopped),
            RepoError::Store(StoreError::Io {
                path: secret.into(),
                source: io::Error::other(secret),
            }),
        ];
        let answers = errors.map(|e| {
            let answer = refused("main", &e);
            assert!(!json(&answer).to_string().contains(secret), "{e}");
            (answer.status, json(&answer)["code"].clone())
        });
        let expected = [
            (422, json!("too_much")),
            (409, json!("incomplete")),
            (422, json!("malformed")),
            (503, json!("stopped")),
            (500, Json::Null),
        ];
        assert_eq!(answers, expected);
    }

    #[test]
    fn an_answer_tells_what_may_be_missing() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let ask = || {
            json(
                &repo
                    .reduce("main", &|| false)
                    .unwrap()
                    .result
                    .unwrap()
                    .answer(None),
            )
        };
        write(&repo, "a", "put_file", &[]);
        let plain = ask();
        assert!(plain.get("unknownOperations").is_none());
        for list in [
            "absentElsewhere",
            "missingContents",
            "malformedObjects",
            "overlongOperations",
            "pendingOperations",
        ] {
            assert!(plain.get(list).is_none());
        }
        // Nobody has members here.
        assert_eq!(plain["governed"], false);
        let op = write(&repo, "b", "move_lines", &[]);
        protect(&repo, "other", &[ABSENT]);
        let told = ask();
        let unknown = json!({ "count": 1, "first": [{ "oid": op, "kind": "move_lines" }] });
        assert_eq!(told["unknownOperations"], unknown);
        assert_eq!(told["absentElsewhere"]["count"], 1);
        assert_eq!(told["absentElsewhere"]["first"][0]["oid"], ABSENT);
        assert_eq!(told["tree"], plain["tree"]);
        let mut op = repo.store.get(&op).unwrap();
        let content = "blob_00000000000000000000000000000000";
        let body = json!({ "kind": "put_file", "path": "c", "blobOid": content });
        let Value::Obj(fields) = &mut op else {
            panic!()
        };
        fields.remove("oid");
        fields.insert("body".into(), body.into());
        let waits = repo.store.put(&op).unwrap();
        let Value::Obj(fields) = &mut op else {
            panic!()
        };
        fields.remove("causalDeps");
        let malformed = repo.store.put(&op).unwrap();
        let told = ask();
        let missing = json!({ "count": 1, "first": [{ "operation": waits, "oid": content }] });
        assert_eq!(told["missingContents"], missing);
        assert_eq!(
            told["malformedObjects"],
            json!({ "count": 1, "first": [malformed] })
        );
        assert_eq!(told["tree"], plain["tree"]);
        // Those that are told of already do not wait for another operation.
        assert!(told.get("pendingOperations").is_none());
        let first = write(&repo, "d", "put_file", &[ABSENT]);
        let second = write(&repo, "e", "put_file", &[&first]);
        let mut both = [first, second];
        both.sort();
        let told = ask();
        assert_eq!(
            told["pendingOperations"],
            json!({ "count": 2, "first": both })
        );
        assert_eq!(told["tree"], plain["tree"]);
    }

    #[test]
    fn what_was_built_on_too_much_is_told_once() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        write(&repo, "a", "put_file", &[]);
        // They do not count, as they lack the form of an operation.
        let mut longs: Vec<String> = (0..12)
            .map(|i| {
                // Each names others than the rest do, as a list that is the same is kept once.
                let mut long = vec![ABSENT.to_owned(); 100_000];
                long.push(format!("operation_{i:032x}"));
                put(
                    &repo,
                    json!({ "type": "operation", "sessionOid": "s", "intentOid": "i",
                        "body": { "kind": "note" }, "causalDeps": long, "lamport": i }),
                )
            })
            .collect();
        longs.sort();
        let on: Vec<_> = longs
            .iter()
            .map(|l| write(&repo, l, "put_file", &[l]))
            .collect();
        let fold = fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let fold = fold.unwrap();
        let overlong = fold.overlong.clone();
        assert!(overlong.count > 0 && overlong.count < 12);
        let notes = format!("{:?}", notes_of(&fold));
        assert!(notes.contains(&format!("such as on {}", overlong.first[0])));
        let tag = repo.tag("main").unwrap();
        let told = Reduced::new("main", &tag, fold, REDUCED_BYTES).unwrap();
        let told = json(&told.answer(None));
        assert_eq!(
            told["overlongOperations"],
            json!({ "count": overlong.count, "first": overlong.first })
        );
        // All others wait for what is absent.
        let mut waits: Vec<_> = longs.iter().chain(&on).collect();
        waits.retain(|oid| !overlong.first.contains(oid));
        waits.sort();
        assert_eq!(
            told["pendingOperations"],
            json!({ "count": 24 - overlong.count, "first": waits })
        );
        assert_eq!(told["tree"].as_object().unwrap().len(), 1);
    }

    #[test]
    fn what_is_only_counted_is_not_told_as_something_else() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let fold = fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let mut fold = fold.unwrap();
        let ops = |of: std::ops::Range<usize>| of.map(|i| format!("operation_{i:032x}"));
        fold.pending = ops(0..3000).collect();
        fold.overlong = ops(0..1000).collect();
        assert_eq!(waiting(&fold).0, 2000);
        assert!(waiting(&fold).1.into_iter().eq(&fold.pending[1000..]));
        fold.overlong = ops(0..1500).collect();
        assert_eq!((fold.overlong.count, Listed::<String>::MAX), (1500, 1000));
        assert_eq!(waiting(&fold), (1500, Vec::new()));
        let notes = format!("{:?}", notes_of(&fold));
        assert!(notes.contains("1500 operations wait for another one\""));
        let tag = repo.tag("main").unwrap();
        let told = Reduced::new("main", &tag, fold, REDUCED_BYTES).unwrap();
        let told = json(&told.answer(None));
        assert_eq!(told["overlongOperations"]["count"], 1500);
        assert_eq!(
            told["overlongOperations"]["first"]
                .as_array()
                .unwrap()
                .len(),
            NOTICES
        );
        assert_eq!(
            told["pendingOperations"],
            json!({ "count": 1500, "first": [] })
        );
    }

    #[test]
    fn the_log_says_what_each_key_signed() {
        let share = |revoked, [bytes, operations, deps]: [u64; 3]| Share {
            actor: "human:a".into(),
            public_key: "KEY".into(),
            revoked,
            bytes,
            operations,
            deps,
        };
        for limit in [
            Limit::ObjectBytes,
            Limit::Operations,
            Limit::CausalDeps,
            Limit::MergedAncestorBytes,
        ] {
            let source = ReduceError::LimitExceeded {
                limit,
                max: 1,
                actual: 2,
            };
            let shares = vec![share(false, [7, 3, 20]), share(true, [5, 4, 10])];
            let notes = why_not(&RepoError::TooMuch { source, shares });
            assert_eq!(notes.len(), 3);
            assert!(notes[0].1.contains(limit.name()));
            // In the order that they came in.
            let text = |i: usize| (notes[i].0, notes[i].1.as_str());
            let first = "7 bytes, 3 operations and 20 names of what these were built on are signed \
                         by human:a with the key KEY";
            assert_eq!(text(1), ("error", first));
            let second = "5 bytes, 4 operations and 10 names of what these were built on are signed \
                          by human:a with the revoked key KEY";
            assert_eq!(text(2), ("error", second));
        }
    }

    #[test]
    fn what_a_member_takes_is_no_less_than_a_reduction_counts() {
        let [root, a, b] = [(); 3].map(|()| generate_keypair().unwrap());
        let signed = |mut object: Json, key: &Keypair| -> Value {
            let kind = object["type"].as_str().unwrap().to_owned();
            let fields: Value = object.clone().into();
            let oid = avcs_core::compute_oid(&kind, fields.as_obj().unwrap()).unwrap();
            let sig = sign_message(&key.private_key, &oid).unwrap();
            object["sig"] = json!({ "keyId": "k", "alg": "ed25519", "sig": sig });
            object.into()
        };
        let dir = tempfile::tempdir().unwrap();
        let repo = with_roots(
            dir.path(),
            vec![PublicKey::from_pem(&root.public_key).unwrap()],
        );
        for (who, key) in [("a", &a), ("b", &b)] {
            let m = json!({ "type": "membership", "actorId": who, "publicKey": key.public_key,
                "role": "proposer", "issuedBy": "root", "createdAt": "t" });
            repo.store.put(&signed(m, &root)).unwrap();
        }
        let blob = |data: String| {
            let blob = json!({ "type": "blob", "data": data, "encoding": "base64" });
            repo.store.put(&blob.into()).unwrap()
        };
        let whole = |part: &str, n: usize| {
            let whole = json!({ "type": "blob", "data": "", "encoding": "base64", "chunked": true,
                "chunks": vec![part; n] });
            repo.store.put(&whole.into()).unwrap()
        };
        // Nothing of this is kept, but it counts all the same.
        let large = blob("!".repeat(4 << 20));
        let contents = [395, 25].map(|n| whole(&large, n));
        let texts = |n: usize| vec!["xxxxxxxxxxxxxxxxxxxxxxxxx"; n];
        for (n, (who, key)) in [("b", &b)].into_iter().chain([("a", &a); 7]).enumerate() {
            let op = json!({ "type": "operation", "sessionOid": "s", "intentOid": "i",
                "actor": { "kind": "human", "id": who }, "declaredPurpose": "p", "lamport": n,
                "target": { "entityKind": "file", "entityId": "f" }, "createdAt": "t",
                "body": { "kind": "put_file", "path": format!("{n}"), "x": texts(500_000),
                    "blobOid": contents[usize::from(who == "b")] },
                "causalDeps": [] });
            repo.store.put(&signed(op, key)).unwrap();
        }
        lock(&repo.usage).recount();
        repo.count_usage().unwrap();
        let fold = fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let error = fold.unwrap_err();
        assert_eq!(error.limit(), Some(Limit::ObjectBytes));
        assert_eq!(refused("main", &error).status, 422);
        let RepoError::TooMuch { shares, .. } = &error else {
            panic!("{error}")
        };
        let notes = why_not(&error);
        assert_eq!((shares.len(), notes.len()), (2, 3));
        for (i, (who, key)) in [("a", &a), ("b", &b)].into_iter().enumerate() {
            assert!(notes[i + 1].1.contains(&format!("by {who} with the key")));
            assert!(notes[i + 1].1.contains(key.public_key.trim()));
            let key = PublicKey::from_pem(&key.public_key).unwrap();
            let [bytes, ..] = lock(&repo.usage).of(&key);
            assert!(shares[i].bytes <= bytes, "{} {bytes}", shares[i].bytes);
        }
    }

    /// If this fails, look whether the same objects may give another answer now.
    #[test]
    fn the_rules_go_with_the_crates_that_reduce() {
        let toml = include_str!("../Cargo.toml");
        let pins: HashSet<_> = toml.lines().filter(|l| l.starts_with("avcs-")).collect();
        let revs = pins.iter().map(|l| l.split("rev = ").nth(1).unwrap());
        let revs: HashSet<_> = revs.collect();
        let rev = "\"5b564c33ae703606f637d69cfdbc2c66b4e2f32b\" }";
        assert_eq!((pins.len(), revs, RULES), (5, [rev].into(), 5));
        // What `avcs-repo` counts for a name.
        assert_eq!(crate::limits::OPERATION_DEP_BYTES, 96);
    }

    #[test]
    fn nothing_is_told_of_a_repository_without_objects_that_an_empty_one_would_not() {
        let dir = tempfile::tempdir().unwrap();
        let root = PublicKey::from_pem(&generate_keypair().unwrap().public_key).unwrap();
        let made = with_roots(dir.path(), vec![root])
            .reduce("main", &|| false)
            .unwrap()
            .result
            .unwrap();
        let empty = Reduced::empty("main").unwrap();
        assert_eq!(json(&made.answer(None)), json(&empty.answer(None)));
        assert_eq!(Reduced::empty("other").unwrap_err().status, 404);
    }
}
