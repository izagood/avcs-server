//! `GET /reduced`: the state of a view, for those who do not keep a copy of the repository.
//!
//! The reduction itself is the business of `avcs-repo`. Here is what one may cost, what is kept of
//! it, and how it is told, in the form that the reference implementation has.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use avcs_core::{Value, base64, compute_oid, sha256_hex};
use avcs_reducer::policy::MATERIALIZER_VERSION;
use avcs_reducer::{Conflict, ConflictOption, FileConflict, ReduceError, SynthBlob};
use avcs_repo::{Absent, Fold, FoldOptions, RepoError, fold_view_until};
use avcs_store::StoreError;
use axum::body::Bytes;
use serde::Serialize;
use serde_json::json;

use crate::answer::Answer;
use crate::json_bytes;
use crate::limits::{
    CONTENT_PART_LEAST, FOLD_AGAIN, FOLD_SPARE, FOLDS_KEPT_BYTES, FOLDS_WAITING, NOTICES,
    REDUCED_BLOB, REDUCED_BLOB_READ, REDUCED_BYTES, REDUCED_TREE,
};
use crate::line::Line;
use crate::repo::{Repo, lock};
use crate::weight::footprint;

/// Goes into every tag. To be changed when the same objects give another answer than before, as
/// after an update of the crates that reduce them.
const RULES: u32 = 6;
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
    /// The contents of the tree that no operation names by this oid.
    synth: BTreeMap<String, SynthBlob>,
}

/// An answer about a content, or how much room it takes to make one.
#[derive(Debug)]
pub(crate) enum Content {
    Answer(Answer),
    /// So many bytes at most.
    Large(usize),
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
    conflicts: Cow<'a, [Conflict]>,
    file_conflicts: FileConflicts<'a>,
    /// Only if it is so: the conflicts are all there, with only the [`start`] of each `key`, `reason`
    /// and `file`, with nothing in any `purpose`, `regions` and `evidence`, and without the owners.
    /// Each `file` in `set_aside` and `unmerged` is only the start, too.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    conflict_text_omitted: bool,
    blocked_reasons: &'a BTreeMap<String, String>,
    untrusted_evidence: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    tree: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    synth: Option<Vec<&'a String>>,
    tree_omitted: bool,
    /// Edits that wait for a decision, as there would be too much to merge.
    #[serde(skip_serializing_if = "Option::is_none")]
    set_aside: Option<Notice<SetAsideEdit<'a>>>,
    /// The files that are shown as they were settled for the same reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    unmerged: Option<Notice<UnmergedFile<'a>>>,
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

#[derive(Serialize)]
struct SetAsideEdit<'a> {
    operation: &'a str,
    file: &'a str,
    by: &'a [String],
    limit: &'static str,
}

#[derive(Serialize)]
struct UnmergedFile<'a> {
    file: &'a str,
    limit: &'static str,
}

/// The files with edits that overlap, with the places in question or without.
#[derive(Serialize)]
#[serde(untagged)]
enum FileConflicts<'a> {
    Whole(&'a [FileConflict]),
    Bare(Vec<BareConflict<'a>>),
}

/// A [`FileConflict`] with the start of its path, and without the places. `ops` tell which it is.
#[derive(Serialize)]
struct BareConflict<'a> {
    file: &'a str,
    ops: &'a [String],
    /// Always empty: clients expect a list.
    regions: [(); 0],
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    atomic: bool,
}

impl<'a> From<&'a FileConflict> for BareConflict<'a> {
    fn from(c: &'a FileConflict) -> Self {
        Self {
            file: start(&c.file),
            ops: &c.ops,
            regions: [],
            atomic: c.atomic,
        }
    }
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

/// The start of a name, of which whoever made it chose the length.
fn short(name: &str) -> String {
    name.chars().take(64).collect()
}

/// The start of a text: as many whole characters as take up to 64 bytes in JSON.
fn start(text: &str) -> &str {
    let mut room: usize = 64;
    let end = text.char_indices().find(|&(_, c)| {
        let size = json_bytes(c);
        let over = size > room;
        room = room.saturating_sub(size);
        over
    });
    end.map_or(text, |(at, _)| &text[..at])
}

/// A conflict with no more than the start of each text in it, and without the purposes, the notes of
/// the policy and the owners. `id` tells which it is.
fn without_text(conflict: &Conflict) -> Conflict {
    let option = |o: &ConflictOption| ConflictOption {
        op_oid: o.op_oid.clone(),
        actor: o.actor.clone(),
        purpose: String::new(),
        evidence: Vec::new(),
        ..*o
    };
    Conflict {
        id: conflict.id.clone(),
        key: start(&conflict.key).to_owned(),
        kind: conflict.kind,
        options: conflict.options.iter().map(option).collect(),
        recommended_op: conflict.recommended_op.clone(),
        reason: start(&conflict.reason).to_owned(),
        required_owners: Vec::new(),
    }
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
        let aside = fold.set_aside.iter().map(|a| SetAsideEdit {
            operation: &a.operation,
            file: &a.file,
            by: &a.by,
            limit: a.limit.name(),
        });
        let unmerged = fold.unmerged.iter().map(|u| UnmergedFile {
            file: &u.file,
            limit: u.limit.name(),
        });
        let (malformed, overlong) = (&fold.malformed, &fold.overlong);
        let mut body = Body {
            view,
            cursor: tag.cursor,
            materializer: MATERIALIZER_VERSION,
            tree_hash: &r.tree_hash,
            statuses: statuses.map(|(k, v)| (&**k, v.to_string())).collect(),
            head_ops: &r.head_ops,
            conflicts: Cow::Borrowed(&r.conflicts),
            file_conflicts: FileConflicts::Whole(&fold.file_conflicts),
            conflict_text_omitted: false,
            blocked_reasons: &r.blocked_reasons,
            untrusted_evidence: fold.untrusted,
            tree: has_room.then_some(&r.tree),
            synth: has_room.then(|| r.synth_blobs.keys().collect()),
            tree_omitted: !has_room,
            set_aside: Notice::of(fold.set_aside.len(), aside),
            unmerged: Notice::of(fold.unmerged.len(), unmerged),
            unknown_operations: Notice::of(fold.unknown.len(), unknown),
            absent_elsewhere: Notice::of(elsewhere.count, absent),
            missing_contents: Notice::of(fold.missing.len(), missing),
            overlong_operations: Notice::of(overlong.count, overlong.first.iter()),
            pending_operations: Notice::of(waiting, pending.iter().copied()),
            malformed_objects: Notice::of(malformed.count, malformed.first.iter()),
            governed: fold.governed,
        };
        let write = |body: &Body| {
            let mut text = Bounded {
                bytes: Vec::new(),
                max,
            };
            let written = serde_json::to_writer(&mut text, body);
            written.ok().map(|()| text.bytes)
        };
        let mut text = write(&body);
        let has_text = !(fold.file_conflicts.is_empty() && r.conflicts.is_empty())
            || body.set_aside.is_some()
            || body.unmerged.is_some();
        if text.is_none() && has_text {
            // The state is worth more than the places, which the contents of the edits tell, too.
            let bare = fold.file_conflicts.iter().map(BareConflict::from);
            body.file_conflicts = FileConflicts::Bare(bare.collect());
            body.conflicts = r.conflicts.iter().map(without_text).collect();
            for edit in body.set_aside.iter_mut().flat_map(|n| &mut n.first) {
                edit.file = start(edit.file);
            }
            for unmerged in body.unmerged.iter_mut().flat_map(|n| &mut n.first) {
                unmerged.file = start(unmerged.file);
            }
            body.conflict_text_omitted = true;
            text = write(&body);
        }
        if text.is_none() && has_room {
            // As if it had too many entries: clients know what to do without it.
            (body.tree, body.synth, body.tree_omitted) = (None, None, true);
            text = write(&body);
        }
        let text = text.ok_or_else(|| too_much("reduced_bytes", max as u64))?;
        Ok(Self {
            etag: tag.etag.clone(),
            body: text.into(),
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

    /// `GET /reduced/blob/:oid`, for somebody who read the answer with the tag `known`. If that takes
    /// more than `room` bytes, it tells how much it takes. What is stored is read from `repo` each
    /// time, as it may have been redacted.
    pub fn blob(
        &self,
        repo: Option<&Repo>,
        oid: &str,
        view: &str,
        known: Option<&str>,
        room: usize,
    ) -> Result<Content, Answer> {
        let etag = Some(self.etag.clone());
        let tagged = |status, body| {
            let etag = etag.clone();
            let answer = Answer::ok(body);
            Ok(Content::Answer(Answer {
                status,
                etag,
                ..answer
            }))
        };
        if known.is_some_and(|known| known != self.etag) {
            let error = "reduction changed — re-read /reduced";
            return tagged(412, json!({ "error": error, "etag": self.etag }));
        }
        let mut text = Base64::new(&format!(r#"{{"oid":"{oid}","data":""#), room);
        match (self.synth.get(oid), repo) {
            (Some(SynthBlob::Merged(content)), _) => text.push(content),
            (Some(SynthBlob::Same(blob)), Some(repo)) => {
                repo.read_content(blob, |part| {
                    text.push(part);
                    match text.size() > REDUCED_BLOB {
                        true => Err(too_large(blob, "reduced_blob", REDUCED_BLOB as u64)),
                        false => Ok(()),
                    }
                })?;
            }
            _ => {
                let error = "not a synthetic blob of this view's current reduction";
                return tagged(404, json!({ "error": error, "oid": oid, "view": view }));
            }
        }
        let size = text.size();
        Ok(match text.end() {
            Some(text) => Content::Answer(Answer {
                etag,
                ..Answer::text(text)
            }),
            None => Content::Large(size),
        })
    }

    fn bytes(&self) -> usize {
        let synth = self.synth.iter().map(|(oid, blob)| {
            oid.len()
                + match blob {
                    SynthBlob::Merged(content) => content.len(),
                    SynthBlob::Same(blob) => blob.len(),
                }
        });
        self.body.len() + synth.sum::<usize>()
    }
}

/// What comes after the data in the answer with a content.
const BLOB_END: &str = r#"","encoding":"base64"}"#;

/// A text that ends with a content in base64, which comes in parts. Of one that would take more
/// than `room`, only the size is known in the end.
struct Base64 {
    text: Option<String>,
    room: usize,
    /// Bytes of the text without the content, and of the content.
    around: usize,
    content: usize,
    /// The last bytes, if they do not make up a group of three.
    rest: Vec<u8>,
}

impl Base64 {
    fn new(start: &str, room: usize) -> Self {
        // At once, as a text that grows takes up to twice as much.
        let mut text = String::with_capacity(room);
        text.push_str(start);
        Self {
            around: text.len() + BLOB_END.len(),
            text: Some(text),
            room,
            content: 0,
            rest: Vec::new(),
        }
    }

    /// Bytes of the whole text.
    fn size(&self) -> usize {
        self.around + self.content.div_ceil(3) * 4
    }

    fn push(&mut self, mut part: &[u8]) {
        self.content += part.len();
        if self.size() > self.room {
            self.text = None;
        }
        let Some(text) = &mut self.text else {
            return;
        };
        if !self.rest.is_empty() {
            let (more, after) = part.split_at(part.len().min(3 - self.rest.len()));
            self.rest.extend_from_slice(more);
            part = after;
            if self.rest.len() < 3 {
                return;
            }
            text.push_str(&base64::encode(&self.rest));
            self.rest.clear();
        }
        let (whole, rest) = part.split_at(part.len() / 3 * 3);
        // In pieces, so that there is no second copy of all of it.
        for piece in whole.chunks(3 << 14) {
            text.push_str(&base64::encode(piece));
        }
        self.rest.extend_from_slice(rest);
    }

    fn end(self) -> Option<String> {
        let mut text = self.text?;
        text.push_str(&base64::encode(&self.rest));
        text.push_str(BLOB_END);
        Some(text)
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

fn unusable() -> Answer {
    let reason = "an object that this view needs cannot be used";
    refusal(422, "malformed", reason)
}

fn too_much(limit: &str, max: u64) -> Answer {
    let reason = format!("this view is too large to be reduced here: {limit} exceeds {max}");
    Answer {
        status: 422,
        ..Answer::ok(json!({ "error": reason, "code": "too_much", "limit": limit, "max": max }))
    }
}

/// A content is over a limit. It can still be had in the parts that `blob` names.
fn too_large(blob: &str, limit: &str, max: u64) -> Answer {
    let reason = format!("this content is too large to be sent whole: {limit} exceeds {max}");
    Answer {
        status: 422,
        ..Answer::ok(json!({
            "error": reason, "code": "too_much", "limit": limit, "max": max, "blob": blob,
        }))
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
    if let (RepoError::TooMuchSettled { .. }, Some(limit)) = (e, e.limit()) {
        let (limit, max) = (limit.name(), limit.max());
        let reason = format!(
            "what was finalized in this view is too large to be merged here: {limit} exceeds {max}"
        );
        return Answer {
            status: 422,
            ..Answer::ok(json!({
                "error": reason, "code": "too_much_settled", "limit": limit, "max": max,
            }))
        };
    }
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
        RepoError::Malformed { .. }
        | RepoError::Mismatch(_)
        | RepoError::Redacted(_)
        | RepoError::Reduce(_) => unusable(),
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
    /// Read the content that is stored as `oid`, and give it to `take` part by part. Fails if any
    /// of it is not what was stored: nobody is to take what a redaction left for the content. Fails
    /// also if that takes more than [`REDUCED_BLOB_READ`].
    fn read_content(
        &self,
        oid: &str,
        mut take: impl FnMut(&[u8]) -> Result<(), Answer>,
    ) -> Result<(), Answer> {
        let whole = self.sound_blob(oid)?;
        let data = |blob: &Value| {
            let data = blob.str_field("data").unwrap_or_default();
            base64::decode_lenient(data)
        };
        let parts = match (whole.get("chunked"), whole.get("chunks")) {
            (Some(Value::Bool(true)), Some(Value::Arr(parts))) => parts,
            _ => return take(&data(&whole)),
        };
        // Many parts may be the same, such as of a file that is empty for the most part.
        let mut last: Option<(&str, Vec<u8>)> = None;
        let mut read = footprint(&whole);
        for part in parts {
            let part = part.as_str().ok_or_else(unusable)?;
            let content = match last.take() {
                Some(same) if same.0 == part => same.1,
                _ => {
                    let blob = self.sound_blob(part)?;
                    read += footprint(&blob).max(CONTENT_PART_LEAST);
                    if read > REDUCED_BLOB_READ {
                        return Err(too_large(oid, "reduced_blob_read", REDUCED_BLOB_READ));
                    }
                    // Nothing writes that, and no view is reduced with it.
                    if blob.get("chunked") == Some(&Value::Bool(true)) {
                        return Err(unusable());
                    }
                    data(&blob)
                }
            };
            take(&content)?;
            last = Some((part, content));
        }
        Ok(())
    }

    /// Read a blob that has to be here as it was stored first.
    fn sound_blob(&self, oid: &str) -> Result<Value, Answer> {
        let blob = match self.store.get(oid) {
            Err(StoreError::NotFound(_)) => {
                let reason = "the content is not here any more";
                return Err(refusal(409, "incomplete", reason));
            }
            blob => blob?,
        };
        let fields = blob.as_obj().ok_or_else(unusable)?;
        if compute_oid("blob", fields).is_ok_and(|is| is == oid) {
            return Ok(blob);
        }
        Err(match blob.get("redacted") {
            Some(Value::Bool(true)) => refusal(410, "redacted", "the content was redacted"),
            _ => unusable(),
        })
    }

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
    if let Some(first) = fold.set_aside.first() {
        let (n, oid, file) = (fold.set_aside.len(), &first.operation, short(&first.file));
        notes.push(format!(
            "{n} edits wait for a decision, as there would be too much to merge, such as {oid} of \
             {file:?}: {} is over its limit",
            first.limit.name()
        ));
    }
    if let Some(first) = fold.unmerged.first() {
        let (n, file) = (fold.unmerged.len(), short(&first.file));
        notes.push(format!(
            "{n} files are shown as they were finalized, as there would be too much to merge, such \
             as {file:?}: {} is over its limit",
            first.limit.name()
        ));
    }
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
    if let RepoError::TooMuchSettled { source, shares } = e {
        let limit = e.limit().map_or("", |l| l.name());
        notes = vec![format!("it is not reduced: {source}")];
        notes.extend(crate::first(shares.iter().map(|s| {
            let (actor, amount) = (&s.actor, s.amount);
            format!("about {amount} of the {limit} are in finalized files that {actor} edited")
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
    use avcs_core::identity::{Keypair, PublicKey, generate_keypair, sign_message};
    use avcs_reducer::Limit;
    use avcs_repo::{SettledShare, Share};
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
        assert_eq!(new(size).unwrap().body.len(), size);
        let least = new(size - 1).unwrap().body.len();
        let answer = new(least - 1).unwrap_err();
        assert_eq!(answer.status, 422);
        assert_eq!(json(&answer)["limit"], "reduced_bytes");
    }

    #[test]
    fn the_tree_is_left_out_if_there_is_no_room_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        for n in 0..20 {
            write(&repo, &format!("{n}{}", "x".repeat(1000)), "put_file", &[]);
        }
        let fold = || fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let tag = repo.tag("main").unwrap();
        let new = |max| Reduced::new("main", &tag, fold().unwrap(), max);
        let whole = json(&new(REDUCED_BYTES).unwrap().answer(None));
        assert_eq!(whole["tree"].as_object().unwrap().len(), 20);
        let mut told = json(&new(10_000).unwrap().answer(None));
        assert_eq!(told["treeOmitted"], true);
        // Nothing else is missing.
        assert!(told.get("tree").is_none() && told.get("synth").is_none());
        for field in ["tree", "synth", "treeOmitted"] {
            told[field] = whole[field].clone();
        }
        assert_eq!(told, whole);
    }

    #[test]
    fn options_are_told_in_short_if_there_is_no_room_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        for n in 0..2 {
            let content = blob(&repo, &[b'a' + n]);
            put(
                &repo,
                json!({ "type": "operation", "sessionOid": "s", "intentOid": "i",
                    "actor": { "kind": "human", "id": "human:a" },
                    "target": { "entityKind": "file", "entityId": "f" },
                    "body": { "kind": "put_file", "path": "f", "blobOid": content },
                    "causalDeps": [], "declaredPurpose": "é".repeat(5000), "lamport": n,
                    "createdAt": "t" }),
            );
        }
        let fold = || fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let tag = repo.tag("main").unwrap();
        let new = |max| Reduced::new("main", &tag, fold().unwrap(), max);
        let whole = json(&new(REDUCED_BYTES).unwrap().answer(None));
        let told = json(&new(5000).unwrap().answer(None));
        assert_eq!(told["conflictTextOmitted"], true);

        // The notes of the policy are left out, too. All else is the same.
        let mut expected = whole;
        assert!(expected.get("conflictTextOmitted").is_none());
        expected["conflictTextOmitted"] = true.into();
        let conflict = &mut expected["conflicts"][0];
        assert!(conflict["id"].is_string());
        let options = conflict["options"].as_array_mut().unwrap();
        assert_eq!(options.len(), 2);
        for option in options {
            assert!(option["opOid"].is_string());
            assert!(!option["evidence"].as_array().unwrap().is_empty());
            option["purpose"] = "".into();
            option["evidence"] = json!([]);
        }
        assert_eq!(told, expected);
    }

    #[test]
    fn the_owners_are_left_out_if_there_is_no_room_for_them() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let mut policy = json!(avcs_reducer::policy::default_policy("t"));
        policy["type"] = "policy".into();
        policy["owners"] = json!([{ "scope": "file:*", "owners": ["human:o"] }]);
        let policy = put(&repo, policy);
        repo.store.set_ref("policy", &policy).unwrap();
        for n in 0..2 {
            let content = blob(&repo, &[b'a' + n]);
            put(
                &repo,
                json!({ "type": "operation", "sessionOid": "s", "intentOid": "i",
                    "actor": { "kind": "human", "id": "human:a" },
                    "target": { "entityKind": "file", "entityId": "f" },
                    "body": { "kind": "put_file", "path": "f", "blobOid": content },
                    "causalDeps": [], "declaredPurpose": "p", "lamport": n, "createdAt": "t" }),
            );
        }
        let fold = || fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let tag = repo.tag("main").unwrap();
        let new = |max| Reduced::new("main", &tag, fold().unwrap(), max).unwrap();
        let whole = new(REDUCED_BYTES);
        let size = whole.body.len();
        let whole = json(&whole.answer(None));
        assert_eq!(whole["conflicts"][0]["requiredOwners"], json!(["human:o"]));
        // With just enough room, nothing is left out.
        assert_eq!(json(&new(size).answer(None)), whole);
        let told = json(&new(size - 1).answer(None));
        assert_eq!(told["conflictTextOmitted"], true);
        let (told, whole) = (&told["conflicts"][0], &whole["conflicts"][0]);
        assert!(told.get("requiredOwners").is_none());
        for field in ["id", "key", "kind", "recommendedOp"] {
            assert_eq!(told[field], whole[field], "{field}");
        }
    }

    #[test]
    fn the_start_of_a_text_has_a_size() {
        for (text, chars) in [
            ("", 0),
            ("a", 64),
            ("é", 32),
            ("한", 21),
            ("😀", 16),
            ("\"", 32),
            ("\n", 32),
            ("\u{8}", 32),
            ("\u{1}", 10),
            ("\u{7f}", 64),
        ] {
            let cut = start(&text.repeat(100)).to_owned();
            assert_eq!(cut, text.repeat(chars));
            assert!(json!(cut).to_string().len() <= 64 + 2);
            // What fits is left as it is.
            assert_eq!(start(&cut), cut);
        }
    }

    #[test]
    fn conflicts_are_told_with_the_start_of_their_names_if_that_is_too_much() {
        for fill in ["x", "\u{1}"] {
            let dir = tempfile::tempdir().unwrap();
            let repo = repo(dir.path());
            let base = blob(&repo, b"1\n2");
            let sides = ["a\n2", "b\n2"].map(|side| blob(&repo, side.as_bytes()));
            for n in 0..20 {
                let path = format!("{n:02}{}", fill.repeat(4094));
                for (at, side) in sides.iter().enumerate() {
                    edit(&repo, &path, at, &base, side);
                }
            }
            let fold = || fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
            let tag = repo.tag("main").unwrap();
            let new = |max| Reduced::new("main", &tag, fold().unwrap(), max);
            let whole = new(REDUCED_BYTES).unwrap();
            let max = whole.body.len() / 2;
            let whole = json(&whole.answer(None));
            assert!(whole.get("conflictTextOmitted").is_none());
            let answer = new(max).unwrap().answer(None);
            assert_eq!(answer.status, 200);
            let told = json(&answer);
            assert_eq!(told["conflictTextOmitted"], true);
            assert_eq!(told["treeOmitted"], false);

            // All else is the same.
            let mut expected = whole;
            expected["conflictTextOmitted"] = true.into();
            let cut = |text: &mut Json| *text = start(text.as_str().unwrap()).into();
            let conflicts = expected["conflicts"].as_array_mut().unwrap();
            assert_eq!(conflicts.len(), 20);
            for conflict in conflicts {
                cut(&mut conflict["key"]);
                cut(&mut conflict["reason"]);
                for option in conflict["options"].as_array_mut().unwrap() {
                    option["purpose"] = "".into();
                }
            }
            let files = expected["fileConflicts"].as_array_mut().unwrap();
            assert_eq!(files.len(), 20);
            for conflict in files {
                cut(&mut conflict["file"]);
                assert_eq!(conflict["regions"].as_array().unwrap().len(), 1);
                conflict["regions"] = json!([]);
            }
            assert_eq!(told, expected);
        }
    }

    #[test]
    fn what_was_not_merged_is_told_with_the_start_of_its_names_if_that_is_too_much() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        write(&repo, "a", "put_file", &[]);
        let tag = repo.tag("main").unwrap();
        let file = |n: usize| format!("{n:03}{}", "é\u{1}".repeat(1000));
        let new = |max, asides: usize, unmerged: usize| {
            let fold = fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
            let mut fold = fold.unwrap();
            fold.set_aside = (0..asides)
                .map(|n| avcs_repo::SetAside {
                    operation: ABSENT.into(),
                    file: file(n),
                    by: vec!["human:a".into()],
                    limit: Limit::ConcurrentEdits,
                })
                .collect();
            fold.unmerged = (0..unmerged)
                .map(|n| avcs_repo::Unmerged {
                    file: file(n),
                    limit: Limit::ComparedLines,
                })
                .collect();
            Reduced::new("main", &tag, fold, max).unwrap()
        };
        // Either of them is enough, also without any conflict.
        for (asides, unmerged) in [(120, 130), (120, 0), (0, 130)] {
            let whole = new(REDUCED_BYTES, asides, unmerged);
            let size = whole.body.len();
            let whole = json(&whole.answer(None));
            assert!(whole.get("conflictTextOmitted").is_none());
            assert_eq!(new(size, asides, unmerged).body.len(), size);
            let told = json(&new(size - 1, asides, unmerged).answer(None));

            // All else is the same.
            let mut expected = whole;
            expected["conflictTextOmitted"] = true.into();
            for (list, count) in [("setAside", asides), ("unmerged", unmerged)] {
                assert_eq!(expected.get(list).is_some(), count > 0);
                if count == 0 {
                    continue;
                }
                assert_eq!(expected[list]["count"], count);
                let first = expected[list]["first"].as_array_mut().unwrap();
                assert_eq!(first.len(), NOTICES);
                for (n, entry) in first.iter_mut().enumerate() {
                    assert_eq!(entry["file"], file(n));
                    // 3 bytes, and 7 times 8 more.
                    entry["file"] = format!("{n:03}{}", "é\u{1}".repeat(7) + "é").into();
                }
            }
            assert_eq!(told, expected);
        }
    }

    #[test]
    fn a_content_is_read_up_to_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let limit = |oid: &str| {
            let mut size = 0;
            let done = repo.read_content(oid, |part| {
                size += part.len();
                Ok(())
            });
            done.map(|()| size).map_err(|answer| {
                let told = json(&answer);
                assert_eq!((answer.status, &told["code"]), (422, &json!("too_much")));
                assert_eq!(
                    (&told["blob"], &told["max"]),
                    (&json!(oid), &json!(REDUCED_BLOB_READ))
                );
                told["limit"].clone()
            })
        };
        // As clients make them: 48 MiB in parts of 64 KiB, all of them different.
        let part = |n: usize| {
            let mut bytes = vec![b'x'; 64 << 10];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            blob(&repo, &bytes)
        };
        let parts: Vec<_> = (0..768).map(part).collect();
        let parts: Vec<_> = parts.iter().map(String::as_str).collect();
        assert_eq!(limit(&whole(&repo, &parts)), Ok(48 << 20));
        // Whatever a part has besides its data counts, and so does each part.
        let over = Err(json!("reduced_blob_read"));
        let heavy = |n: usize| {
            put(
                &repo,
                json!({ "type": "blob", "data": "", "encoding": "base64", "n": n,
                    "x": "x".repeat(7 << 20) }),
            )
        };
        let heavy = [heavy(0), heavy(1)];
        let light = [blob(&repo, b""), blob(&repo, b"x")];
        for (two, fit, many) in [(&heavy, 18, 20), (&light, 8000, 8200)] {
            let of = |n: usize| {
                let parts: Vec<_> = (0..n).map(|i| two[i % 2].as_str()).collect();
                limit(&whole(&repo, &parts))
            };
            assert!(of(fit).is_ok());
            assert_eq!(of(many), over);
        }
    }

    fn blob(repo: &Repo, content: &[u8]) -> String {
        let data = base64::encode(content);
        put(
            repo,
            json!({ "type": "blob", "data": data, "encoding": "base64" }),
        )
    }

    fn whole(repo: &Repo, parts: &[&str]) -> String {
        put(
            repo,
            json!({ "type": "blob", "data": "", "encoding": "base64", "chunked": true,
                "chunks": parts }),
        )
    }

    fn edit(repo: &Repo, path: &str, n: usize, base: &str, content: &str) -> String {
        let actor = json!({ "kind": "human", "id": "human:a" });
        put(
            repo,
            json!({ "type": "operation", "sessionOid": "s", "intentOid": "i", "actor": actor,
                "target": { "entityKind": "file", "entityId": path },
                "body": { "kind": "edit_file", "path": path, "blobOid": content,
                    "baseBlobOid": base },
                "causalDeps": [], "declaredPurpose": "p", "lamport": n, "createdAt": "t" }),
        )
    }

    fn reduced(repo: &Repo) -> Arc<Reduced> {
        repo.reduce("main", &|| false).unwrap().result.unwrap()
    }

    /// Ask for the content of the file `path`, first without the room for it.
    fn content(repo: &Repo, reduced: &Reduced, path: &str) -> (bool, Answer) {
        let oid = json(&reduced.answer(None))["tree"][path].clone();
        let oid = oid.as_str().unwrap();
        let ask = |room| reduced.blob(Some(repo), oid, "main", None, room);
        match ask(1024) {
            Err(answer) | Ok(Content::Answer(answer)) => (false, answer),
            Ok(Content::Large(room)) => {
                assert!(matches!(ask(room - 1), Ok(Content::Large(n)) if n == room));
                let Ok(Content::Answer(answer)) = ask(room) else {
                    panic!()
                };
                assert_eq!(answer.body.len(), room);
                (true, answer)
            }
        }
    }

    #[test]
    fn a_content_in_parts_is_the_same_as_in_one() {
        for n in 0..10 {
            let bytes: Vec<u8> = (0..n).collect();
            for size in 1..5 {
                let mut text = Base64::new("", 100);
                bytes.chunks(size).for_each(|part| text.push(part));
                assert_eq!(text.size(), base64::encode(&bytes).len() + BLOB_END.len());
                assert_eq!(text.end().unwrap(), base64::encode(&bytes) + BLOB_END);
            }
        }
    }

    #[test]
    fn a_content_that_no_edit_changed_is_read_from_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let base = blob(&repo, b"1\n2");
        let small = blob(&repo, b"small");
        let bytes: Vec<u8> = (0..5000u32).map(|n| (n % 89) as u8 + b' ').collect();
        let parts = [&bytes[..2000], &bytes[2000..2001], &bytes[2001..]].map(|b| blob(&repo, b));
        let large = whole(&repo, &parts.each_ref().map(String::as_str));
        edit(&repo, "small", 1, &base, &small);
        edit(&repo, "large", 2, &base, &large);
        let made = reduced(&repo);
        assert_eq!(made.synth.len(), 2);
        // Nor are they held.
        assert!(made.bytes() - made.body.len() < 500);
        for (path, is_large, bytes) in [("small", false, &b"small"[..]), ("large", true, &bytes)] {
            let (was_large, answer) = content(&repo, &made, path);
            assert_eq!((was_large, answer.status), (is_large, 200));
            let told = json(&answer);
            assert_eq!(told["oid"], json(&made.answer(None))["tree"][path]);
            assert_eq!(told["data"], base64::encode(bytes));
            assert_eq!(answer.etag.as_ref(), Some(&made.etag));
        }
        // Only by the oid that it has in the tree.
        let stored = made.blob(Some(&repo), &small, "main", None, 1024).unwrap();
        assert!(matches!(stored, Content::Answer(a) if a.status == 404));

        // Nothing that was read before is kept, and nothing else goes for the content.
        let refused = |path| {
            let (_, answer) = content(&repo, &made, path);
            (answer.status, json(&answer)["code"].clone())
        };
        let stub = |reason: &str| {
            json!({ "type": "blob", "data": base64::encode(reason.as_bytes()),
                "encoding": "base64", "redacted": true })
        };
        for oid in [&small, &parts[1]] {
            repo.store
                .overwrite_at(oid, &stub("SECRET").into())
                .unwrap();
        }
        assert_eq!(refused("small"), (410, json!("redacted")));
        assert_eq!(refused("large"), (410, json!("redacted")));
        let other = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
        repo.store.overwrite_at(&small, &other.into()).unwrap();
        assert_eq!(refused("small"), (422, json!("malformed")));
        for oid in [&small, &parts[1]] {
            repo.store.delete_object(oid).unwrap();
        }
        assert_eq!(refused("small"), (409, json!("incomplete")));
        assert_eq!(refused("large"), (409, json!("incomplete")));
    }

    #[test]
    fn a_content_that_is_too_large_is_refused_before_it_is_all_read() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let base = blob(&repo, b"1\n2");
        let part = blob(&repo, &vec![b'x'; 1 << 20]);
        let fits = whole(&repo, &[part.as_str(); 47]);
        let over = whole(&repo, &[part.as_str(); 49]);
        edit(&repo, "fits", 1, &base, &fits);
        edit(&repo, "over", 2, &base, &over);
        let made = reduced(&repo);
        assert_eq!(content(&repo, &made, "fits").1.status, 200);
        repo.store.delete_object(&fits).unwrap();
        let (_, answer) = content(&repo, &made, "over");
        let told = json(&answer);
        assert_eq!((answer.status, &told["code"]), (422, &json!("too_much")));
        assert_eq!(
            (&told["limit"], &told["blob"]),
            (&json!("reduced_blob"), &json!(over))
        );
    }

    #[test]
    fn edits_that_are_set_aside_are_told() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let base = blob(&repo, b"1\n2");
        let mut ops = Vec::new();
        for n in 0..9 {
            // Only what is too much is told.
            if n > 0 {
                let told = json(&reduced(&repo).answer(None));
                assert!(told.get("setAside").is_none() && told.get("unmerged").is_none());
            }
            let content = blob(&repo, format!("{n}\n2").as_bytes());
            ops.push(edit(&repo, "f", n, &base, &content));
        }
        let told = json(&reduced(&repo).answer(None));
        let first = json!([{ "operation": ops[8], "file": "f", "by": ["human:a"],
            "limit": "concurrent_edits" }]);
        assert_eq!(told["setAside"], json!({ "count": 1, "first": first }));
        assert_eq!(told["statuses"][&ops[8]], "needs_decision");
        assert!(told.get("unmerged").is_none());

        // One without the other.
        let fold = fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let mut fold = fold.unwrap();
        assert!(notes_of(&fold)[0].1.contains(&ops[8]));
        fold.set_aside.clear();
        let file = "é".repeat(1000);
        fold.unmerged = vec![avcs_repo::Unmerged {
            file: file.clone(),
            limit: Limit::ComparedLines,
        }];
        let notes = notes_of(&fold);
        assert!(notes[0].1.contains("compared_lines") && notes[0].1.chars().count() < 250);
        let tag = repo.tag("main").unwrap();
        let told = Reduced::new("main", &tag, fold, REDUCED_BYTES).unwrap();
        let told = json(&told.answer(None));
        let first = json!([{ "file": file, "limit": "compared_lines" }]);
        assert_eq!(told["unmerged"], json!({ "count": 1, "first": first }));
        assert!(told.get("setAside").is_none());
    }

    #[test]
    fn conflicts_are_told_without_their_text_if_that_is_too_much() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let base = blob(&repo, b"1\n2");
        for n in 0..2 {
            let content = blob(&repo, format!("{}\n2", "xy".repeat(5000 + n)).as_bytes());
            edit(&repo, "f", n, &base, &content);
        }
        let fold = || fold_view_until(&repo.store, "main", &FoldOptions::default(), &|| false);
        let tag = repo.tag("main").unwrap();
        let new = |max| Reduced::new("main", &tag, fold().unwrap(), max);
        let whole = new(REDUCED_BYTES).unwrap();
        let size = whole.body.len();
        let whole = json(&whole.answer(None));
        assert!(whole.get("conflictTextOmitted").is_none());
        assert_eq!(new(size).unwrap().body.len(), size);
        let bare = new(size - 1).unwrap();
        assert!(bare.body.len() < 5000);
        let bare_size = bare.body.len();
        let bare = json(&bare.answer(None));
        assert_eq!(bare["conflictTextOmitted"], true);
        // All else is the same.
        let mut expected = whole.clone();
        expected["conflictTextOmitted"] = true.into();
        let reason = &mut expected["conflicts"][0]["reason"];
        *reason = start(reason.as_str().unwrap()).into();
        for option in expected["conflicts"][0]["options"].as_array_mut().unwrap() {
            assert_ne!(option["purpose"], "");
            option["purpose"] = "".into();
        }
        let region = &expected["fileConflicts"][0]["regions"][0];
        assert_eq!(region["base"], "1");
        expected["fileConflicts"][0]["regions"] = json!([]);
        assert_eq!(bare, expected);
        // What tells which conflict it is, is there.
        assert!(bare["conflicts"][0]["id"].is_string());
        assert_eq!(bare["fileConflicts"][0]["ops"].as_array().unwrap().len(), 2);
        let least = new(bare_size - 1).unwrap();
        assert_eq!(json(&least.answer(None))["treeOmitted"], true);
        assert_eq!(new(least.body.len() - 1).unwrap_err().status, 422);
    }

    #[test]
    fn what_was_finalized_and_is_too_much_is_told_apart() {
        let source = ReduceError::LimitExceeded {
            limit: Limit::ComparedLines,
            max: 1,
            actual: 2,
        };
        let shares = [("human:a", 7), ("human:b", 5)].map(|(actor, amount)| SettledShare {
            actor: actor.into(),
            amount,
        });
        let e = RepoError::TooMuchSettled {
            source,
            shares: shares.into(),
        };
        let answer = refused("main", &e);
        let told = json(&answer);
        assert_eq!(
            (answer.status, &told["code"], &told["limit"]),
            (422, &json!("too_much_settled"), &json!("compared_lines"))
        );
        assert!(!told.to_string().contains("human:") && !may_pass(&e));
        let notes = why_not(&e);
        assert_eq!(notes.len(), 3);
        assert!(notes[0].1.contains("compared_lines") && !notes[0].1.contains("human:"));
        let first = "about 7 of the compared_lines are in finalized files that human:a edited";
        assert_eq!((notes[1].0, notes[1].1.as_str()), ("error", first));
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
        let rev = "\"60b5d72cb94fadf966a755fd266d56b7ad8507a2\" }";
        assert_eq!((pins.len(), revs, RULES), (5, [rev].into(), 6));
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
