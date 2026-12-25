//! `GET /reduced`: the state of a view, for those who do not keep a copy of the repository.
//!
//! The reduction itself is the business of `avcs-repo`. Here is what one may cost, what is kept of
//! it, and how it is told, in the form that the reference implementation has.

use std::collections::BTreeMap;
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
use tokio::sync::Semaphore;

use crate::answer::Answer;
use crate::limits::{
    FOLD_AGAIN, FOLDS_KEPT_BYTES, FOLDS_WAITING, NOTICES, REDUCED_BYTES, REDUCED_TREE,
};
use crate::places::Places;
use crate::repo::{Repo, lock};

/// Goes into every tag. To be changed when the same objects give another answer than before, as
/// after an update of the crates that reduce them.
const RULES: u32 = 1;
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
        let r = fold.reduction;
        let has_room = r.tree.len() <= REDUCED_TREE;
        let statuses = r.statuses.iter();
        let unknown = fold.unknown.iter().map(|u| UnknownOperation {
            oid: &u.operation,
            // Whoever made it chose the name.
            kind: u.kind.chars().take(64).collect(),
        });
        let elsewhere = &fold.absent_elsewhere;
        let absent = elsewhere.first.iter();
        let absent = absent.map(|Absent { named_by, oid }| AbsentObject { oid, named_by });
        let missing = fold.missing.iter().map(|m| MissingContent {
            operation: &m.operation,
            oid: &m.blob,
        });
        let malformed = &fold.malformed;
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
            synth: r.synth_blobs,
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
    /// Whether it was given up.
    pub stopped: bool,
    pub result: Result<Arc<Reduced>, Answer>,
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
        });
        let etag = etag(&of.to_string());
        Ok(Tag { etag, cursor })
    }

    /// Reduce `view`, until `stop` says that it takes too long. Nobody is kept from writing
    /// meanwhile, so it is done again if the repository changed, but not without end.
    pub(crate) fn reduce(&self, view: &str, stop: &dyn Fn() -> bool) -> Result<Outcome, Answer> {
        let mut before = self.tag(view)?;
        for attempt in 1.. {
            let fold = fold_view_until(&self.store, view, &FoldOptions::default(), stop);
            let after = self.tag(view)?;
            let is_same = before == after;
            if !is_same && attempt < ATTEMPTS && !stop() {
                before = after;
                continue;
            }
            let stopped = fold.as_ref().is_err_and(RepoError::is_stopped);
            // What the disk or a lock did may be over the next time.
            let passes = fold.as_ref().is_err_and(may_pass);
            let result = match fold {
                Ok(fold) => {
                    self.tell_of(view, &fold);
                    Reduced::new(view, &before, fold, REDUCED_BYTES).map(Arc::new)
                }
                Err(e) => {
                    self.tell_why(view, &e);
                    Err(refused(view, &e))
                }
            };
            return Ok(Outcome {
                tag: before,
                keep: is_same && !passes,
                stopped,
                result,
            });
        }
        unreachable!("the last attempt returns")
    }

    fn tell_of(&self, view: &str, fold: &Fold) {
        let name = format!("{}: view {view}", self.name());
        let unknown = fold.unknown.iter();
        let unknown = unknown.map(|u| format!("{} has the unknown kind {:?}", u.operation, u.kind));
        crate::log_first("warning", &name, unknown);
        let elsewhere = &fold.absent_elsewhere;
        if let Some(first) = elsewhere.first.first() {
            let (oid, by, n) = (&first.oid, &first.named_by, elsewhere.count);
            crate::log(
                "warning",
                format_args!(
                    "{name}: heads of other views lack {n} objects, such as {oid}, named by {by}"
                ),
            );
        }
        if let Some(first) = fold.missing.first() {
            let (oid, by, n) = (&first.blob, &first.operation, fold.missing.len());
            crate::log(
                "warning",
                format_args!("{name}: {n} operations lack a content, such as {by}: {oid}"),
            );
        }
        if !fold.governed {
            crate::log(
                "warning",
                format_args!("{name}: there are no members, so nothing is checked"),
            );
        }
        if let Some(first) = fold.malformed.first.first() {
            let n = fold.malformed.count;
            crate::log(
                "warning",
                format_args!("{name}: {n} objects are malformed, such as {first}"),
            );
        }
    }

    fn tell_why(&self, view: &str, e: &RepoError) {
        let name = format!("{}: view {view}", self.name());
        crate::log("error", format_args!("{name} is not reduced: {e}"));
        if let RepoError::TooMuch { shares, .. } = e {
            let shares = shares.iter().map(|s| {
                let (actor, key, bytes) = (&s.actor, &s.public_key, s.bytes);
                format!("{bytes} bytes are signed by {actor} with the key {key}")
            });
            crate::log_first("error", &name, shares);
        }
    }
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
    pub waiting: Places,
    pub turn: Arc<Semaphore>,
}

impl Default for Folds {
    fn default() -> Self {
        Self {
            kept: Mutex::default(),
            waiting: Places::new(FOLDS_WAITING),
            turn: Arc::new(Semaphore::new(1)),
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
    use avcs_core::identity::{PublicKey, generate_keypair};
    use avcs_reducer::Limit;
    use avcs_repo::Share;
    use avcs_store::ObjectStore;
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
            bytes: 1,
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
        for list in ["absentElsewhere", "missingContents", "malformedObjects"] {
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
