//! `POST /finalize`: make a checkpoint the protected head of a view.
//!
//! Whether that may be done is the business of `avcs-repo`. Here is who may try how often, and how
//! the verdict is told, in the form that the reference implementation has.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use avcs_core::Value;
use avcs_core::identity::PublicKey;
use avcs_objects::{Protection, RoleName};
use avcs_repo::{Finalize, Listed, Refusal, RepoError, Verdict, finalize_message, finalize_until};
use avcs_store::StoreError;
use serde_json::{Value as Json, json};

use crate::answer::Answer;
use crate::limits::{FINALIZE_AGAIN, FINALIZE_LONG, NOTICES, PATH_BYTES};
use crate::members::Role;
use crate::refs;
use crate::repo::{Repo, lock, parse};

/// The body of a request.
#[derive(Debug)]
pub(crate) struct Request {
    view: String,
    checkpoint: String,
    parent: Option<String>,
    by: String,
    signature: Option<String>,
}

impl Request {
    pub fn read(body: &[u8]) -> Result<Self, Answer> {
        let body = parse(body)?;
        let text = |name| body.str_field(name).map(str::to_owned);
        let (Some(view), Some(checkpoint), Some(by)) =
            (text("view"), text("newCheckpoint"), text("by"))
        else {
            let reason = "finalize requires string { view, newCheckpoint, by }";
            return Err(Answer::error(400, reason));
        };
        let signature = body.get("sig").and_then(|sig: &Value| sig.str_field("sig"));
        Ok(Self {
            view,
            checkpoint,
            parent: text("parentHead"),
            by,
            signature: signature.map(str::to_owned),
        })
    }
}

/// What somebody asks to be done with the head of a view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    Finalize,
    Integrate,
}

impl Act {
    /// The head is what it was. The `code` is for programs.
    pub fn refused(self, status: u16, code: &str, reason: &str) -> Answer {
        self.refusal(status, json!({ "reason": reason, "code": code }))
    }

    /// The same with a `body` that tells why.
    pub fn refusal(self, status: u16, mut body: Json) -> Answer {
        match self {
            Self::Finalize => body["finalized"] = false.into(),
            Self::Integrate => body["verdict"] = "rejected".into(),
        }
        Answer {
            status,
            ..Answer::ok(body)
        }
    }

    /// The same request may be fine later.
    pub fn later(self, code: &str, reason: &str, wait: Duration) -> Answer {
        Answer {
            retry_after: Some(wait.as_secs().max(1)),
            ..self.refused(503, code, reason)
        }
    }

    pub fn stopped(self, wait: Duration) -> Answer {
        let reason = match self {
            Self::Finalize => "finalizing this view takes too long",
            Self::Integrate => "integrating into this view takes too long",
        };
        self.later("stopped", reason, wait)
    }

    /// There is no such checkpoint, or something that it needs is not here.
    pub fn missing(self) -> Answer {
        let reason = "the checkpoint, or something that it needs, is not here";
        self.refused(422, "missing_object", reason)
    }

    /// Why there is no verdict. Whom it is about is not told, nor any path.
    pub fn failed(self, e: RepoError) -> Answer {
        if let Some(limit) = e.limit() {
            let done = match self {
                Self::Finalize => "finalized",
                Self::Integrate => "integrated into",
            };
            let (limit, max) = (limit.name(), limit.max());
            let reason = format!("this view is too large to be {done} here: {limit} exceeds {max}");
            return self.refused(422, "too_much", &reason);
        }
        match e {
            RepoError::Content { source, .. } => self.failed(*source),
            RepoError::NoSuchView(_) => self.refused(422, "no_such_view", "there is no such view"),
            RepoError::LockLost(_)
            | RepoError::Unsettled
            | RepoError::Store(StoreError::LockTimeout(_)) => {
                self.later("busy", "the repository is busy", Duration::from_secs(5))
            }
            RepoError::Store(StoreError::NotFound(_) | StoreError::InvalidOid(_))
            | RepoError::Incomplete(_) => self.missing(),
            RepoError::Store(e) => e.into(),
            RepoError::NoRoot
            | RepoError::Malformed { .. }
            | RepoError::Mismatch(_)
            | RepoError::Redacted(_)
            | RepoError::Reduce(_)
            | RepoError::TooMuch { .. }
            | RepoError::TooMuchSettled { .. } => {
                self.refused(422, "malformed", "an object that this needs cannot be used")
            }
        }
    }
}

fn first<T>(all: &Listed<T>, tell: impl Fn(&T) -> Json) -> Json {
    let first: Vec<_> = all.first.iter().take(NOTICES).map(tell).collect();
    json!({ "count": all.count, "first": first })
}

fn answer(refusal: &Refusal) -> Answer {
    // Somebody else was faster: the only thing that a new checkpoint is sure to help with.
    let status = match refusal {
        Refusal::HeadMoved { .. } => 409,
        _ => 422,
    };
    Act::Finalize.refusal(status, explain(refusal))
}

/// Why, for people and for programs.
pub(crate) fn explain(refusal: &Refusal) -> Json {
    let mut body = json!({ "reason": refusal.to_string(), "code": refusal.code() });
    // What the reason only counts.
    match refusal {
        Refusal::Missing(oids)
        | Refusal::Quarantined(oids)
        | Refusal::Unpromoted(oids)
        | Refusal::Unaccepted(oids)
        | Refusal::Rollback(oids)
        | Refusal::Weakened(oids)
        | Refusal::ChangesRequested(oids) => body["objects"] = first(oids, |oid| json!(oid)),
        Refusal::MissingIntents(named)
        | Refusal::MissingContents(named)
        | Refusal::DamagedContents(named) => {
            body["objects"] = first(named, |n| json!({ "operation": n.operation, "oid": n.oid }));
        }
        Refusal::Unmerged { operations, files } => {
            body["objects"] = first(operations, |oid| json!(oid));
            // Whoever made a path chose its length. One that is too long is only counted.
            let paths = files.first.iter().filter(|f| f.len() <= PATH_BYTES);
            let paths: Vec<_> = paths.take(NOTICES).collect();
            body["files"] = json!({ "count": files.count, "first": paths });
        }
        _ => {}
    }
    body
}

/// What a request about the head of a view says of who makes it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Claim<'a> {
    /// The name of the view.
    pub view: &'a str,
    /// Who asks.
    pub by: &'a str,
    /// What they have to sign.
    pub message: &'a str,
    /// Their signature of it.
    pub signature: Option<&'a str>,
}

/// The rules of a view for which a claim does not do.
#[derive(Debug)]
pub(crate) struct Lacking {
    rules: Option<Protection>,
    /// The least role that would do.
    pub needs: RoleName,
}

impl Repo {
    /// Whether there is such a view. The name may be made up, and nothing else is read for it.
    fn has_view(&self, view: &str) -> Result<bool, StoreError> {
        let oid = refs::read(&self.store, &format!("view:{view}"))?;
        Ok(view == "main" || oid.is_some())
    }

    /// The protection of a view, as `avcs-repo` takes it.
    fn rules(&self, view: &str) -> Result<Option<Protection>, RepoError> {
        let Some(oid) = refs::read(&self.store, &format!("protection:{view}"))? else {
            return Ok(None);
        };
        let malformed = |reason: String| RepoError::Malformed {
            oid: oid.clone(),
            reason,
        };
        let rules = match self.store.get(&oid) {
            Err(e @ StoreError::Corrupt { .. }) => {
                return Err(match self.store.unread(&oid)? {
                    Some(reason) => malformed(reason.to_string()),
                    None => e.into(),
                });
            }
            rules => rules?,
        };
        if rules.str_field("type") != Some("protection") {
            return Err(malformed("not a protection".into()));
        }
        let rules: Protection = rules.to_typed().map_err(|e| malformed(e.to_string()))?;
        match Role::from(rules.finalize_role.as_str()) {
            Role::Maintainer | Role::Admin => Ok(Some(rules)),
            _ => Err(malformed("finalizeRole is too low".into())),
        }
    }

    /// `None` if whoever makes `claim` signed it with a key of the role that the view takes. This
    /// takes little, so it is for before a request waits for its turn. It decides nothing for good:
    /// what it goes by may change until then, and `avcs-repo` looks at all of it again.
    pub(crate) fn lacking(&self, act: Act, claim: &Claim) -> Result<Option<Lacking>, Answer> {
        let members = self.members()?;
        let signature = claim.signature.unwrap_or_default();
        let has = |least| {
            let signed = |key: &PublicKey| key.verify(claim.message, signature);
            members.signed(claim.by, least, signed)
        };
        let rules = self.rules(claim.view);
        let needs = match &rules {
            Ok(Some(rules)) => rules.finalize_role.clone(),
            // No rules take less.
            _ => RoleName::Maintainer,
        };
        if has(Role::from(needs.as_str())) {
            return Ok(None);
        }
        if !self.has_view(claim.view)? {
            return Err(act.failed(RepoError::NoSuchView(claim.view.to_owned())));
        }
        let rules = rules.map_err(|e| act.failed(e))?;
        Ok(Some(Lacking { rules, needs }))
    }

    /// Refuse a request that [`finalize`](Self::finalize) would refuse for who makes it, with the
    /// same answer; see [`lacking`](Self::lacking).
    pub(crate) fn may_finalize(&self, request: &Request) -> Result<(), Answer> {
        let parent = request.parent.as_deref();
        let claim = Claim {
            view: &request.view,
            by: &request.by,
            message: &finalize_message(&request.view, &request.checkpoint, parent),
            signature: request.signature.as_deref(),
        };
        let Some(Lacking { rules, needs }) = self.lacking(Act::Finalize, &claim)? else {
            return Ok(());
        };
        let current = self.store.get_ref(&format!("head:{}", request.view))?;
        let force = rules.is_some_and(|rules| rules.allow_force_push);
        let is_free = force && !parent.is_some_and(|p| p.contains(':'));
        Err(answer(&if current.as_deref() != parent && !is_free {
            Refusal::HeadMoved { current }
        } else {
            let by = request.by.clone();
            Refusal::Role { by, needs }
        }))
    }

    /// Whether anything can be judged by what is stored, for this `view`, and be kept in `name`, the
    /// longest ref that is written for it.
    pub(crate) fn ready(&self, act: Act, view: &str, name: &str) -> Result<(), Answer> {
        // The name goes into those of a lock and a ref, so it is not for whoever asks to make up.
        if view != "main"
            && !self
                .store
                .list_refs()?
                .contains_key(&format!("view:{view}"))
        {
            return Err(act.failed(RepoError::NoSuchView(view.to_owned())));
        }
        if !refs::is_kept(name) {
            let reason = match act {
                Act::Finalize => "there can be no head for a view with this name",
                Act::Integrate => {
                    "there can be no record for a view and a ticket with these names: ask with another \
                     `ticketId`, such as a shorter one"
                }
            };
            return Err(act.refused(422, "unusable_name", reason));
        }
        // Whatever is gone would not be missed.
        self.see_to_revocations()?;
        self.see_to_packs()?;
        Ok(())
    }

    /// Finalize, until `stop` says that it takes too long: then there is no answer, and the head is
    /// what it was. Nobody is kept from writing meanwhile. What the verdict rests on is read again
    /// just before the head changes, and if it is not the same, it is judged anew.
    pub(crate) fn finalize(
        &self,
        request: &Request,
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<Answer>, Answer> {
        let Request {
            view, checkpoint, ..
        } = request;
        self.ready(Act::Finalize, view, &format!("head:{view}"))?;
        let asked = Finalize {
            view,
            checkpoint,
            parent: request.parent.as_deref(),
            by: &request.by,
            signature: request.signature.as_deref(),
        };
        match finalize_until(&self.store, &asked, stop) {
            Ok(Verdict::Finalized) => {
                // The log has nothing new, but the refs have.
                self.wake();
                let (name, by) = (self.name(), &request.by);
                crate::log(
                    "info",
                    format_args!("{name}: view {view}: {by:?} finalized {checkpoint}"),
                );
                let body = json!({ "finalized": true, "head": checkpoint });
                Ok(Some(Answer::ok(body)))
            }
            Ok(Verdict::Refused(refusal)) => Ok(Some(answer(&refusal))),
            Err(e) if e.is_stopped() => Ok(None),
            Err(e) => Err(Act::Finalize.failed(e)),
        }
    }
}

/// A repository, and the key of somebody who finalizes or integrates there.
type Who = (String, String);

/// Who finalizes or integrates now, and who has to wait because it took long the last time.
#[derive(Debug, Default)]
pub(crate) struct Attempts {
    /// `None` while it goes on.
    all: Arc<Mutex<HashMap<Who, Option<Instant>>>>,
}

/// Somebody finalizes or integrates, until this is dropped.
#[derive(Debug)]
pub(crate) struct Attempt {
    who: Who,
    pause: Duration,
    all: Arc<Mutex<HashMap<Who, Option<Instant>>>>,
}

impl Attempts {
    /// One at a time for each key and repository, and only after the pause that the last one takes.
    pub fn begin(&self, act: Act, repo: &str, key: String) -> Result<Attempt, Answer> {
        let who = (repo.to_owned(), key);
        let now = Instant::now();
        let mut all = lock(&self.all);
        all.retain(|_, until| until.is_none_or(|until| until > now));
        match all.get(&who) {
            Some(None) => {
                let reason = "another request with this key is being worked on";
                return Err(act.later("busy", reason, Duration::from_secs(5)));
            }
            Some(Some(until)) => return Err(act.stopped(*until - now)),
            None => {}
        }
        all.insert(who.clone(), None);
        Ok(Attempt {
            who,
            pause: Duration::ZERO,
            all: self.all.clone(),
        })
    }
}

impl Attempt {
    /// It took so long, or was given up. What is quick can be done again at once, and of the rest
    /// nobody has more than half of the time.
    pub fn took(&mut self, time: Duration, is_stopped: bool) {
        self.pause = match is_stopped {
            true => FINALIZE_AGAIN,
            false if time < FINALIZE_LONG => Duration::ZERO,
            false => time,
        };
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let mut all = lock(&self.all);
        match self.pause.is_zero() {
            true => all.remove(&self.who),
            false => all.insert(self.who.clone(), Some(Instant::now() + self.pause)),
        };
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::members::Decided;
    use avcs_core::identity::{Keypair, generate_keypair, sign_message};
    use avcs_repo::{FoldOptions, fold_view};
    use avcs_store::ObjectStore;
    use std::cell::Cell;

    pub(crate) fn signed(mut object: Json, who: &str, key: &Keypair) -> Value {
        let fields: Value = object.clone().into();
        let kind = object["type"].as_str().unwrap();
        let oid = avcs_core::compute_oid(kind, fields.as_obj().unwrap()).unwrap();
        let sig = sign_message(&key.private_key, &oid).unwrap();
        object["sig"] = json!({ "keyId": who, "alg": "ed25519", "sig": sig });
        object.into()
    }

    /// A repository with a maintainer and a file.
    pub(crate) struct Team {
        pub repo: Repo,
        pub root: Keypair,
        pub key: Keypair,
        _dir: tempfile::TempDir,
    }

    impl Team {
        pub fn new() -> Self {
            let team = Self::empty();
            team.write("a.txt");
            team
        }

        /// A repository with a maintainer alone.
        pub fn empty() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let [root, key] = [(); 2].map(|()| generate_keypair().unwrap());
            let roots = vec![PublicKey::from_pem(&root.public_key).unwrap()];
            let store = ObjectStore::new(dir.path()).with_roots(roots.clone());
            store.init().unwrap();
            let repo = Repo::new(store, roots, Decided::default()).unwrap();
            let team = Self {
                repo,
                root,
                key,
                _dir: dir,
            };
            let member = team.membership(&team.key, "maintainer", None);
            team.repo.store.put(&member).unwrap();
            team
        }

        pub fn membership(&self, key: &Keypair, role: &str, end: Option<&str>) -> Value {
            let mut m = json!({ "type": "membership", "actorId": "human:m", "role": role,
                "publicKey": key.public_key, "issuedBy": "root", "createdAt": "t" });
            if let Some(end) = end {
                m["revokedAt"] = end.into();
            }
            signed(m, "root", &self.root)
        }

        pub fn write(&self, path: &str) {
            let blob = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
            let blob = self.repo.store.put(&blob.into()).unwrap();
            let intent = json!({ "type": "intent", "title": "x", "owner": "human:m",
                "kind": "feature", "priority": "p", "constraints": [], "successCriteria": [],
                "allowedScopes": [], "createdAt": "t" });
            let intent = self.repo.store.put(&intent.into()).unwrap();
            let op = json!({ "type": "operation", "sessionOid": "s", "intentOid": intent,
                "actor": { "kind": "human", "id": "human:m" },
                "target": { "entityKind": "file", "entityId": path },
                "body": { "kind": "put_file", "path": path, "blobOid": blob },
                "causalDeps": [], "declaredPurpose": "p", "lamport": 1, "createdAt": "t" });
            self.repo
                .store
                .put(&signed(op, "human:m", &self.key))
                .unwrap();
        }

        /// A checkpoint of `main` as it is.
        pub fn now(&self) -> String {
            let fold = fold_view(&self.repo.store, "main", &FoldOptions::default()).unwrap();
            let r = fold.reduction;
            let cp = json!({ "type": "checkpoint", "viewOid": "v", "headOps": r.head_ops,
                "treeHash": r.tree_hash, "policyOid": "p", "materializerVersion": "m",
                "evidence": {}, "status": "verified", "summary": "", "createdAt": "t" });
            self.repo.store.put(&cp.into()).unwrap()
        }

        fn request(&self, checkpoint: &str) -> Request {
            let parent = self.head();
            let message = finalize_message("main", checkpoint, parent.as_deref());
            let sig = sign_message(&self.key.private_key, &message).unwrap();
            let body = json!({ "view": "main", "newCheckpoint": checkpoint, "by": "human:m",
                "parentHead": parent, "sig": { "keyId": "human:m", "alg": "ed25519", "sig": sig } });
            Request::read(body.to_string().as_bytes()).unwrap()
        }

        pub fn head(&self) -> Option<String> {
            self.repo.store.get_ref("head:main").unwrap()
        }
    }

    fn told(answer: &Answer) -> (u16, Json) {
        let body: Json = serde_json::from_slice(&answer.body).unwrap();
        (answer.status, body["code"].clone())
    }

    #[test]
    fn it_stops_when_it_is_told_to_and_nobody_waits_for_it_to_write() {
        let team = Team::new();
        let checkpoint = team.now();
        let request = team.request(&checkpoint);
        let asked = Cell::new(0);
        let until = |most: usize| {
            asked.set(0);
            let stop = || {
                assert!(team.repo.writing.try_lock().is_ok());
                asked.replace(asked.get() + 1) >= most
            };
            team.repo.finalize(&request, &stop).unwrap()
        };
        // The last time is just before the head is written.
        let mut most = 0;
        let done = loop {
            match until(most) {
                None => assert_eq!(team.head(), None, "{most}"),
                Some(done) => break done,
            }
            most += 1;
        };
        assert!(most > 3);
        assert_eq!(done.status, 200);
        assert_eq!(team.head(), Some(checkpoint));
    }

    #[test]
    fn what_changes_meanwhile_counts() {
        // How often it is asked whether to stop, if nothing changes.
        let usual = {
            let team = Team::new();
            let request = team.request(&team.now());
            let asked = Cell::new(0);
            let stop = || {
                asked.set(asked.get() + 1);
                false
            };
            let done = team.repo.finalize(&request, &stop).unwrap().unwrap();
            assert_eq!(done.status, 200);
            asked.get()
        };
        for (change, expected) in [
            ("key", (422, json!("role"))),
            ("head", (409, json!("head_moved"))),
            ("protection", (422, json!("approvals"))),
        ] {
            let team = Team::new();
            let checkpoint = team.now();
            let request = team.request(&checkpoint);
            let store = &team.repo.store;
            let asked = Cell::new(0);
            let stop = || {
                asked.set(asked.get() + 1);
                // The last time is after everything was read again, and the one before that is
                // while the checkpoint is judged.
                if asked.get() == usual - 1 {
                    match change {
                        "key" => {
                            let end = team.membership(&team.key, "maintainer", Some("u"));
                            store.put(&end).unwrap();
                        }
                        "head" => store.set_ref("head:main", &checkpoint).unwrap(),
                        _ => {
                            let rules = json!({ "type": "protection", "view": "main",
                                "requiredChecks": [], "requiredApprovals": 1,
                                "requireOwnerApproval": false, "allowForcePush": false,
                                "finalizeRole": "maintainer", "requireSignedOps": false,
                                "requireUpToDate": true, "createdAt": "t" });
                            let rules = store.put(&rules.into()).unwrap();
                            store.set_ref("protection:main", &rules).unwrap();
                        }
                    }
                }
                false
            };
            let answer = team.repo.finalize(&request, &stop).unwrap().unwrap();
            assert_eq!(told(&answer), expected, "{change}");
            assert_eq!(team.head().is_some(), change == "head");
            // It was judged, and then once more.
            assert!(asked.get() >= usual, "{change}: {} {usual}", asked.get());
        }
    }

    #[test]
    fn it_does_not_begin_without_all_that_counts() {
        let team = Team::new();
        let other = generate_keypair().unwrap();
        let end = team.membership(&other, "admin", Some("u"));
        team.repo.store.put(&end).unwrap();
        assert!(team.repo.see_to_revocations().is_ok());
        let checkpoint = team.now();
        let request = team.request(&checkpoint);
        let oid = {
            let fields = end.as_obj().unwrap();
            avcs_core::compute_oid("membership", fields).unwrap()
        };
        let mut dirs = vec![team.repo.store.root().join("objects")];
        let (_, hex) = oid.rsplit_once('_').unwrap();
        let mut lost = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.to_string_lossy().replace('/', "").contains(&hex[2..]) {
                    lost.push((path.clone(), std::fs::read(&path).unwrap()));
                    std::fs::remove_file(path).unwrap();
                }
            }
        }
        assert!(!lost.is_empty());
        let asked = Cell::new(false);
        let stop = || {
            asked.set(true);
            false
        };
        let refused = team.repo.finalize(&request, &stop).unwrap_err();
        assert_eq!(
            (refused.status, asked.get(), team.head()),
            (500, false, None)
        );
        for (path, bytes) in lost {
            std::fs::write(path, bytes).unwrap();
        }
        let done = team.repo.finalize(&request, &stop).unwrap().unwrap();
        assert_eq!(done.status, 200);
    }

    #[test]
    fn who_may_not_finalize_is_told_the_same_before_the_turn() {
        let team = Team::new();
        let store = &team.repo.store;
        let [low, admin, gone] = [(); 3].map(|()| generate_keypair().unwrap());
        for (who, key, role, end) in [
            ("human:low", &low, "reviewer", None),
            ("human:admin", &admin, "admin", None),
            ("human:gone", &gone, "maintainer", None),
            ("human:gone", &gone, "maintainer", Some("u")),
        ] {
            let mut m = json!({ "type": "membership", "actorId": who, "role": role,
                "publicKey": key.public_key, "issuedBy": "root", "createdAt": "t" });
            if let Some(end) = end {
                m["revokedAt"] = end.into();
            }
            store.put(&signed(m, "root", &team.root)).unwrap();
        }
        let checkpoint = team.now();
        let protect = |view: &str, role: &str, force: bool| {
            let rules = json!({ "type": "protection", "view": view, "requiredChecks": [],
                "requiredApprovals": 0, "requireOwnerApproval": false, "allowForcePush": force,
                "finalizeRole": role, "requireSignedOps": false, "requireUpToDate": true,
                "createdAt": "t" });
            let oid = store.put(&rules.into()).unwrap();
            store.set_ref(&format!("protection:{view}"), &oid).unwrap();
        };
        let views = ["open", "admins", "forced", "low", "lost", "other"];
        for view in views {
            store.set_ref(&format!("view:{view}"), "view_0").unwrap();
        }
        protect("admins", "admin", false);
        protect("forced", "maintainer", true);
        protect("low", "reviewer", false);
        let nowhere = format!("protection_{}", "0".repeat(32));
        store.set_ref("protection:lost", &nowhere).unwrap();
        store.set_ref("protection:other", &checkpoint).unwrap();
        store.set_ref("head:open", "checkpoint_0").unwrap();
        store.set_ref("head:forced", "checkpoint_0").unwrap();

        let long = "x".repeat(300);
        let slashes = "/".repeat(100);
        let made_up = ["", "none", "a\0b", &long, &slashes];
        let mut codes = std::collections::BTreeSet::new();
        for view in ["main"].iter().chain(&views).chain(&made_up) {
            for parent in [None, Some("checkpoint_0"), Some("a:b")] {
                let message = finalize_message(view, &checkpoint, parent);
                let request = |by: &str, key: Option<&Keypair>, message: &str| Request {
                    view: (*view).to_owned(),
                    checkpoint: checkpoint.clone(),
                    parent: parent.map(str::to_owned),
                    by: by.to_owned(),
                    signature: key.map(|k| sign_message(&k.private_key, message).unwrap()),
                };
                let team_key = Some(&team.key);
                for (request, may) in [
                    (request("human:m", team_key, &message), *view != "admins"),
                    (request("human:admin", Some(&admin), &message), true),
                    (request("human:low", Some(&low), &message), false),
                    (request("human:m", Some(&low), &message), false),
                    (request("human:low", team_key, &message), false),
                    (request("human:gone", Some(&gone), &message), false),
                    (request("human:nobody", team_key, &message), false),
                    (request("root", Some(&team.root), &message), false),
                    (request("human:m", team_key, "finalize:x"), false),
                    (request("human:m", None, &message), false),
                ] {
                    let before = team.repo.may_finalize(&request);
                    let case = format!("{request:?}");
                    assert_eq!(before.is_ok(), may, "{case}");
                    if let Err(before) = before {
                        let answer = team.repo.finalize(&request, &|| false);
                        let answer = answer.map_or_else(|a| a, Option::unwrap);
                        let body = |a: &Answer| serde_json::from_slice::<Json>(&a.body).unwrap();
                        assert_eq!(before.status, answer.status, "{case}");
                        assert_eq!(body(&before), body(&answer), "{case}");
                        assert_eq!(before.retry_after, answer.retry_after, "{case}");
                        codes.insert(told(&before).1.as_str().unwrap().to_owned());
                    }
                }
            }
        }
        let expected = [
            "head_moved",
            "malformed",
            "missing_object",
            "no_such_view",
            "role",
        ];
        assert!(codes.iter().eq(expected), "{codes:?}");
        assert_eq!(team.head(), None);
    }

    #[test]
    fn what_may_be_over_the_next_time_is_told_apart() {
        let absent = || StoreError::NotFound("checkpoint_0".into());
        for (error, expected, waits) in [
            (RepoError::LockLost("l".into()), (503, "busy"), true),
            (RepoError::Unsettled, (503, "busy"), true),
            (
                StoreError::LockTimeout("l".into()).into(),
                (503, "busy"),
                true,
            ),
            (absent().into(), (422, "missing_object"), false),
            (RepoError::Mismatch("x".into()), (422, "malformed"), false),
            (RepoError::Redacted("x".into()), (422, "malformed"), false),
        ] {
            let answer = Act::Finalize.failed(error);
            assert_eq!(told(&answer), (expected.0, json!(expected.1)));
            assert_eq!(answer.retry_after.is_some(), waits);
        }
        // Where it is does not concern the client.
        let source = std::io::Error::other("x");
        let path = "/some/where".into();
        let answer = Act::Finalize.failed(StoreError::Io { path, source }.into());
        assert_eq!(answer.status, 500);
        assert!(!String::from_utf8_lossy(&answer.body).contains("where"));
        assert!(answer.fault.is_some());
    }

    #[test]
    fn what_is_not_merged_is_named() {
        let long = "x".repeat(PATH_BYTES + 1);
        let files = [long, "a.txt".into()].into_iter().collect();
        let operations = (0..NOTICES + 1).map(|n| n.to_string()).collect();
        let told = answer(&Refusal::Unmerged { operations, files });
        assert_eq!(told.status, 422);
        let body: Json = serde_json::from_slice(&told.body).unwrap();
        assert_eq!(body["code"], "unmerged");
        assert_eq!(body["objects"]["count"], NOTICES + 1);
        assert_eq!(body["objects"]["first"].as_array().unwrap().len(), NOTICES);
        assert_eq!(body["files"], json!({ "count": 2, "first": ["a.txt"] }));
    }

    #[test]
    fn each_key_waits_for_as_long_as_it_took() {
        let attempts = Attempts::default();
        let begin = |repo: &str, key: &str| attempts.begin(Act::Finalize, repo, key.into());
        let wait = |repo: &str, key: &str| begin(repo, key).unwrap_err().retry_after.unwrap();
        let mut one = begin("a", "k").unwrap();
        assert_eq!(wait("a", "k"), 5);
        // Others go on, and so does the same one elsewhere.
        drop((begin("a", "l").unwrap(), begin("b", "k").unwrap()));
        one.took(FINALIZE_LONG / 2, false);
        drop(one);
        let mut one = begin("a", "k").unwrap();
        one.took(FINALIZE_LONG * 2, false);
        drop(one);
        assert!((8..=10).contains(&wait("a", "k")));
        let mut other = begin("a", "l").unwrap();
        other.took(FINALIZE_LONG, true);
        drop(other);
        assert!((298..=300).contains(&wait("a", "l")));
        assert!(begin("b", "l").is_ok());
        // Whoever has nothing to wait for is forgotten.
        assert_eq!(lock(&attempts.all).len(), 2);
    }
}
