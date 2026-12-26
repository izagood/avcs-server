//! `POST /integrate`: join a checkpoint with the protected head of a view, whatever that is by now.
//! `GET /integrations/:ticket` tells what came of it.
//!
//! What comes of it is the business of `avcs-repo`, which also writes the record. Here is who may
//! ask how often, and how the verdict is told, in the form that the reference implementation has.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::time::{Duration, Instant};

use avcs_core::Value;
use avcs_objects::Integration;
use avcs_repo::{
    Contention, Integrate, Integrated, Refusal, RepoError, integrate_message, integrate_until,
    ticket_of,
};
use avcs_store::StoreError;
use serde_json::{Value as Json, json};

use crate::answer::Answer;
use crate::finalize::{self, Act, Claim, Lacking, explain};
use crate::limits::{
    INTEGRATE_BYTES, INTEGRATION_BYTES, INTEGRATIONS_PER_MINUTE, MEMBER_INTEGRATIONS,
};
use crate::repo::{Repo, lock, parse, text};

/// The body of a request.
#[derive(Debug)]
pub(crate) struct Request {
    view: String,
    checkpoint: String,
    by: String,
    ticket: Option<String>,
    signature: Option<String>,
}

impl Request {
    pub fn read(body: &[u8]) -> Result<Self, Answer> {
        let body = parse(body)?;
        let text = |name| body.str_field(name).map(str::to_owned);
        let (Some(view), Some(checkpoint), Some(by)) =
            (text("view"), text("checkpoint"), text("by"))
        else {
            let reason = "integrate requires string { view, checkpoint, by }";
            return Err(Answer::error(400, reason));
        };
        let is_set = |name| {
            !matches!(
                body.get(name),
                None | Some(Value::Null | Value::Bool(false))
            )
        };
        if is_set("dryRun") || is_set("dry_run") {
            let reason = "this server does not tell what would come of a request without doing it";
            return Err(Act::Integrate.refused(422, "dry_run", reason));
        }
        // For the reference client an empty one is none.
        let ticket = text("ticketId").filter(|ticket| !ticket.is_empty());
        if !ticket.as_deref().is_none_or(is_ticket) {
            let reason = "a `ticketId` is 1 to 128 letters, digits, `.`, `_` and `-`";
            return Err(Answer::error(400, reason));
        }
        let signature = body.get("sig").and_then(|sig: &Value| sig.str_field("sig"));
        Ok(Self {
            view,
            checkpoint,
            by,
            ticket,
            signature: signature.map(str::to_owned),
        })
    }
}

/// As `avcs-repo` takes them.
fn is_ticket(ticket: &str) -> bool {
    let fine = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    (1..=128).contains(&ticket.len()) && ticket.bytes().all(fine)
}

/// The name of the ref to what came of `ticket` last.
fn reference(view: &str, ticket: &str) -> String {
    format!("integration:{view}:{ticket}")
}

/// A request about the head of a view.
#[derive(Debug)]
pub(crate) enum Asked {
    Finalize(finalize::Request),
    Integrate(Request),
}

impl Asked {
    pub fn read(act: Act, body: &[u8]) -> Result<Self, Answer> {
        Ok(match act {
            Act::Finalize => Self::Finalize(finalize::Request::read(body)?),
            Act::Integrate => Self::Integrate(Request::read(body)?),
        })
    }

    pub fn act(&self) -> Act {
        match self {
            Self::Finalize(_) => Act::Finalize,
            Self::Integrate(_) => Act::Integrate,
        }
    }

    /// Refuse a request that has no need to wait for its turn.
    pub fn may(&self, repo: &Repo) -> Result<(), Answer> {
        match self {
            Self::Finalize(request) => repo.may_finalize(request),
            Self::Integrate(request) => repo.may_integrate(request),
        }
    }

    /// Do what is asked, until `stop` says that it takes too long: then there is no answer.
    pub fn judge(&self, repo: &Repo, stop: &dyn Fn() -> bool) -> Result<Option<Answer>, Answer> {
        match self {
            Self::Finalize(request) => repo.finalize(request, stop),
            Self::Integrate(request) => repo.integrate(request, stop),
        }
    }
}

/// What members asked for.
#[derive(Debug, Default)]
pub(crate) struct Integrations {
    /// When each member signed the requests of the last minute.
    lately: HashMap<String, VecDeque<Instant>>,
    /// The records that are counted.
    known: HashSet<String>,
    /// How many of them there are for each member.
    by: HashMap<String, usize>,
}

impl Integrations {
    fn count(&mut self, by: &str) -> Result<(), Answer> {
        const MINUTE: Duration = Duration::from_secs(60);
        self.lately.retain(|_, times| {
            times.retain(|t| t.elapsed() < MINUTE);
            !times.is_empty()
        });
        let times = self.lately.entry(by.to_owned()).or_default();
        if times.len() >= INTEGRATIONS_PER_MINUTE {
            let reason = "too many requests to integrate that this member signed";
            return Err(Answer {
                retry_after: Some(60),
                ..Act::Integrate.refused(429, "too_many", reason)
            });
        }
        times.push_back(Instant::now());
        Ok(())
    }
}

fn conflict(conflicts: &[Contention], integration: Option<&str>) -> Json {
    json!({
        "verdict": "conflict", "packet": { "conflicts": conflicts }, "integration": integration,
    })
}

/// All conflicts if the answer takes no more than `max` bytes. Of more, only what tells them
/// apart, and as many as there is room for.
fn conflict_within(conflicts: &[Contention], integration: Option<&str>, max: usize) -> Answer {
    let whole = Answer {
        status: 409,
        ..Answer::ok(conflict(conflicts, integration))
    };
    if whole.body.len() <= max {
        return whole;
    }
    let mut room = max.saturating_sub(1024);
    let mut few = Vec::new();
    for c in conflicts {
        let options = c
            .options
            .iter()
            .map(|o| json!({ "op": o.op, "actor": o.actor, "purpose": "" }));
        let short = json!({
            "key": c.key, "reason": c.reason, "options": options.collect::<Vec<_>>(),
            "priorDecisions": [],
        });
        let bytes = short.to_string().len() + 1;
        if bytes > room {
            break;
        }
        room -= bytes;
        few.push(short);
    }
    let body = json!({
        "verdict": "conflict", "packet": { "conflicts": few }, "integration": integration,
        "conflictTextOmitted": true, "conflictCount": conflicts.len(),
    });
    Answer {
        status: 409,
        ..Answer::ok(body)
    }
}

fn told(done: Integrated) -> Answer {
    let (status, body) = match done {
        Integrated::Advanced { head, integration } => (
            200,
            json!({ "verdict": "advanced", "head": head, "integration": integration }),
        ),
        Integrated::Conflict {
            conflicts,
            integration,
        } => return conflict_within(&conflicts, integration.as_deref(), INTEGRATE_BYTES),
        Integrated::NeedsEvidence {
            ticket,
            checkpoint,
            tree_hash,
            required_checks,
            missing_locally,
            integration,
        } => (
            428,
            json!({
                "verdict": "needs_evidence", "integratedCheckpoint": checkpoint,
                "treeHash": tree_hash, "requiredChecks": required_checks,
                "missingLocally": missing_locally, "ticketId": ticket, "integration": integration,
            }),
        ),
        Integrated::Refused { why, integration } => {
            let mut body = explain(&why);
            if let Some(integration) = integration {
                body["integration"] = integration.into();
            }
            return Act::Integrate.refusal(422, body);
        }
        Integrated::Queued {
            behind,
            retry_after,
        } => (
            202,
            json!({
                "verdict": "queued", "behindTicket": behind,
                "retryAfterMs": u64::try_from(retry_after.as_millis()).unwrap_or(u64::MAX),
            }),
        ),
    };
    Answer {
        status,
        ..Answer::ok(body)
    }
}

/// How often a request is made in all, to complete what it began.
const ATTEMPTS: usize = 5;

impl Repo {
    /// Refuse a request that [`integrate`](Self::integrate) would refuse for who makes it, before
    /// it leaves a record; see [`lacking`](Self::lacking). Also one of somebody who asked for too
    /// much already.
    fn may_integrate(&self, request: &Request) -> Result<(), Answer> {
        let ticket = request.ticket.as_deref();
        let claim = Claim {
            view: &request.view,
            by: &request.by,
            message: &integrate_message(&request.view, &request.checkpoint, ticket),
            signature: request.signature.as_deref(),
        };
        if let Some(Lacking { needs, .. }) = self.lacking(Act::Integrate, &claim)? {
            let by = request.by.clone();
            let why = Refusal::Role { by, needs };
            return Err(Act::Integrate.refusal(422, explain(&why)));
        }
        lock(&self.integrations).count(&request.by)?;
        // What was done leaves no other record.
        let ticket = ticket.map_or_else(
            || ticket_of(&request.view, &request.checkpoint),
            str::to_owned,
        );
        let before = self.recorded(&request.view, &ticket)?;
        if before.is_some_and(|(_, r)| r.str_field("verdict") == Some("advanced")) {
            return Ok(());
        }
        let count = self.count_integrations(&request.by)?;
        if count >= MEMBER_INTEGRATIONS {
            let (limit, max) = ("memberIntegrations", MEMBER_INTEGRATIONS);
            let mut body =
                json!({ "reason": format!("{limit} exceeds {max}"), "code": "too_many" });
            (body["limit"], body["max"]) = (limit.into(), max.into());
            return Err(Act::Integrate.refusal(413, body));
        }
        Ok(())
    }

    /// How many records there are of what `by` asked for.
    fn count_integrations(&self, by: &str) -> Result<usize, StoreError> {
        let mut counted = lock(&self.integrations);
        for oid in self.store.list_oids(Some("integration"))? {
            if counted.known.contains(&oid) {
                continue;
            }
            // Nobody can be told of one that is damaged.
            let record = match self.find(&oid) {
                Err(StoreError::Corrupt { .. }) => None,
                record => record?,
            };
            if let Some(by) = record.as_ref().and_then(|r| r.str_field("by")) {
                *counted.by.entry(by.to_owned()).or_default() += 1;
            }
            counted.known.insert(oid);
        }
        Ok(counted.by.get(by).copied().unwrap_or_default())
    }

    /// The last record of `ticket`, and its oid.
    fn recorded(&self, view: &str, ticket: &str) -> Result<Option<(String, Value)>, StoreError> {
        let oid = match self.store.get_ref(&reference(view, ticket)) {
            // No ref has such a name.
            Err(StoreError::Io { source, .. })
                if matches!(
                    source.kind(),
                    ErrorKind::InvalidFilename | ErrorKind::InvalidInput
                ) =>
            {
                None
            }
            oid => oid?,
        };
        let Some(oid) = oid else { return Ok(None) };
        let record = self.find(&oid)?;
        let record = record.filter(|r| r.str_field("type") == Some("integration"));
        Ok(record.map(|record| (oid, record)))
    }

    /// `GET /integrations/:ticket`
    pub(crate) fn integration(&self, view: &str, ticket: &str) -> Result<Answer, Answer> {
        let Some((oid, record)) = self.recorded(view, ticket)? else {
            let error = "no such integration ticket";
            return Ok(Answer {
                status: 404,
                ..Answer::ok(json!({ "error": error, "view": view, "ticketId": ticket }))
            });
        };
        let whole = text(&record)?;
        if whole.len() <= INTEGRATION_BYTES {
            return Ok(Answer::text(whole));
        }
        // The rest is short, whatever came of it.
        if let Value::Obj(mut fields) = record {
            fields.remove("conflictKeys");
            fields.insert("conflictKeysOmitted".into(), Value::Bool(true));
            let short = text(&Value::Obj(fields))?;
            if short.len() <= INTEGRATION_BYTES {
                return Ok(Answer::text(short));
            }
        }
        let body = json!({
            "error": format!("this record takes more than {INTEGRATION_BYTES} bytes"),
            "limit": "integrationBytes", "max": INTEGRATION_BYTES, "integration": oid,
        });
        Ok(Answer {
            status: 422,
            ..Answer::ok(body)
        })
    }

    /// Integrate, until `stop` says that it takes too long: then there is no answer, and neither the
    /// head nor the queue is changed. Nobody is kept from writing meanwhile, as in
    /// [`finalize`](Self::finalize).
    fn integrate(
        &self,
        request: &Request,
        stop: &dyn Fn() -> bool,
    ) -> Result<Option<Answer>, Answer> {
        let Request {
            view,
            checkpoint,
            by,
            ..
        } = request;
        self.ready(Act::Integrate, view)?;
        let asked = Integrate {
            view,
            checkpoint,
            by,
            signature: request.signature.as_deref(),
            ticket: request.ticket.as_deref(),
            dry_run: false,
        };
        let mut attempts = 1;
        let done = loop {
            // Whatever was begun is done to the end.
            let stop = || attempts == 1 && stop();
            match integrate_until(&self.store, &asked, &stop) {
                // Made again, the request does what is left of it.
                Err(RepoError::Store(StoreError::Io { source, .. }))
                    if source.kind() == ErrorKind::NotFound && attempts < ATTEMPTS =>
                {
                    attempts += 1;
                }
                done => break done,
            }
        };
        // Also after an error, as something may be written.
        self.wake();
        let done = match done {
            Ok(done) => done,
            Err(e) if e.is_stopped() => return Ok(None),
            Err(e) => return Err(Act::Integrate.failed(e)),
        };
        if let Integrated::Advanced { head, integration } = &done {
            // A ticket that was used before gets the answer from then.
            let record = integration.as_ref().map(|oid| self.store.get(oid));
            let record = record.transpose()?.map(|r| r.to_typed::<Integration>());
            if !matches!(record, Some(Ok(r)) if r.submitted_checkpoint == *checkpoint) {
                let reason = "this ticket was used for another checkpoint: ask with a new one";
                return Ok(Some(Act::Integrate.refused(422, "ticket_used", reason)));
            }
            let name = self.name();
            crate::log(
                "info",
                format_args!("{name}: view {view}: {by:?} integrated {checkpoint}, head {head}"),
            );
        }
        Ok(Some(told(done)))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use avcs_core::identity::{Keypair, generate_keypair, sign_message};
    use avcs_repo::{Contestant, finalize_message};

    use super::*;
    use crate::finalize::tests::{Team, signed};

    fn asking(by: &str, key: &Keypair, checkpoint: &str, ticket: Option<&str>) -> Asked {
        let message = integrate_message("main", checkpoint, ticket);
        let sig = sign_message(&key.private_key, &message).unwrap();
        let body = json!({ "view": "main", "checkpoint": checkpoint, "by": by, "ticketId": ticket,
            "sig": { "keyId": by, "alg": "ed25519", "sig": sig } });
        Asked::read(Act::Integrate, body.to_string().as_bytes()).unwrap()
    }

    fn body(answer: &Answer) -> Json {
        serde_json::from_slice(&answer.body).unwrap()
    }

    impl Team {
        fn ask(&self, checkpoint: &str, ticket: Option<&str>) -> Answer {
            let asked = asking("human:m", &self.key, checkpoint, ticket);
            let done = asked
                .may(&self.repo)
                .map(|()| asked.judge(&self.repo, &|| false));
            done.and_then(|done| done)
                .map_or_else(|a| a, Option::unwrap)
        }

        fn records(&self) -> Vec<Integration> {
            let store = &self.repo.store;
            let oids = store.list_oids(Some("integration")).unwrap();
            let read = |oid: &String| store.get(oid).unwrap().to_typed().unwrap();
            oids.iter().map(read).collect()
        }

        /// The head is what the last record of `ticket` says, or nothing was done.
        fn agrees(&self, checkpoint: &str, ticket: &str) -> bool {
            let record = self.repo.recorded("main", ticket).unwrap();
            let record = record.map(|(_, r)| r.to_typed::<Integration>().unwrap());
            let done = record.filter(|r| r.verdict == "advanced");
            let head = done.map(|r| {
                assert_eq!(r.submitted_checkpoint, checkpoint);
                r.result_checkpoint.unwrap_or(r.submitted_checkpoint)
            });
            head == self.head()
        }

        /// A head with `a.txt`, and a checkpoint that was made beside it with `b.txt` alone.
        fn beside() -> (Self, String) {
            let team = Self::new();
            let first = team.now();
            let other = Self::with(&team, "b.txt");
            assert_eq!(team.ask(&first, None).status, 200);
            (team, other)
        }

        /// A checkpoint of an operation that writes just `path`.
        fn with(&self, path: &str) -> String {
            let before = self.repo.store.list_oids(Some("operation")).unwrap();
            self.write(path);
            let after = self.repo.store.list_oids(Some("operation")).unwrap();
            let new: Vec<_> = after.iter().filter(|o| !before.contains(o)).collect();
            let alone = Self::empty();
            alone.write(path);
            let tree = alone.repo.store.get(&alone.now()).unwrap();
            let cp = json!({ "type": "checkpoint", "viewOid": "v", "headOps": new,
                "treeHash": tree.str_field("treeHash"), "policyOid": "p",
                "materializerVersion": "m", "evidence": {}, "status": "verified", "summary": "",
                "createdAt": "t" });
            self.repo.store.put(&cp.into()).unwrap()
        }

        fn protect(&self, approvals: u32) {
            self.protect_with(approvals, json!([]));
        }

        fn protect_with(&self, approvals: u32, checks: Json) {
            let rules = json!({ "type": "protection", "view": "main", "requiredChecks": checks,
                "integration": { "evidenceMode": "fresh" },
                "requiredApprovals": approvals, "requireOwnerApproval": false,
                "allowForcePush": false, "finalizeRole": "maintainer", "requireSignedOps": false,
                "requireUpToDate": true, "createdAt": "t" });
            let rules = self.repo.store.put(&rules.into()).unwrap();
            self.repo.store.set_ref("protection:main", &rules).unwrap();
        }
    }

    #[test]
    fn wherever_it_stops_the_head_and_the_record_agree() {
        for joined in [false, true] {
            let (team, checkpoint) = match joined {
                true => Team::beside(),
                false => {
                    let team = Team::new();
                    let checkpoint = team.now();
                    (team, checkpoint)
                }
            };
            let (head, records) = (team.head(), team.records().len());
            let asked = asking("human:m", &team.key, &checkpoint, Some("t"));
            let mut most = 0;
            let done = loop {
                let count = Cell::new(0);
                let stop = || {
                    assert!(team.repo.writing.try_lock().is_ok());
                    count.replace(count.get() + 1) >= most
                };
                match asked.judge(&team.repo, &stop).unwrap() {
                    None => {
                        assert_eq!(team.head(), head, "{most}");
                        assert_eq!(team.records().len(), records, "{most}");
                    }
                    Some(done) => break done,
                }
                most += 1;
            };
            assert!(most > 5);
            assert_eq!(done.status, 200);
            assert_eq!(team.records().len(), records + 1);
            assert!(team.agrees(&checkpoint, "t"));
            assert_eq!(body(&done)["head"], json!(team.head()));
        }
    }

    #[test]
    fn whatever_changes_meanwhile_the_head_and_the_record_agree() {
        // How often it is asked whether to stop, if nothing changes.
        let usual = {
            let (team, checkpoint) = Team::beside();
            let count = Cell::new(0);
            let stop = || {
                count.set(count.get() + 1);
                false
            };
            let asked = asking("human:m", &team.key, &checkpoint, Some("t"));
            let done = asked.judge(&team.repo, &stop).unwrap().unwrap();
            assert_eq!(done.status, 200);
            count.get()
        };
        assert!(usual > 5);
        for change in ["key", "head", "protection"] {
            let mut changed = 0;
            for at in 0..usual {
                let (team, checkpoint) = Team::beside();
                let before = team.head();
                let asked = asking("human:m", &team.key, &checkpoint, Some("t"));
                let third = (change == "head").then(|| team.with("c.txt"));
                let count = Cell::new(0);
                let stop = || {
                    if count.replace(count.get() + 1) == at {
                        let store = &team.repo.store;
                        match change {
                            "key" => {
                                let end = team.membership(&team.key, "maintainer", Some("u"));
                                store.put(&end).unwrap();
                            }
                            "head" => store.set_ref("head:main", third.as_ref().unwrap()).unwrap(),
                            _ => team.protect(1),
                        }
                    }
                    false
                };
                let answer = asked.judge(&team.repo, &stop).unwrap().unwrap();
                let told = body(&answer);
                let case = format!("{change} at {at}: {told}");
                match answer.status {
                    200 => {
                        assert!(team.agrees(&checkpoint, "t"), "{case}");
                        // What the head has is what both had.
                        let head = team.repo.store.get(&team.head().unwrap()).unwrap();
                        let Some(Value::Arr(ops)) = head.get("headOps") else {
                            panic!()
                        };
                        assert_eq!(ops.len(), 2, "{case}");
                    }
                    _ => {
                        changed += 1;
                        assert_eq!(answer.status, 422, "{case}");
                        let now = third.or(before);
                        assert_eq!(team.head(), now, "{case}");
                        assert!(
                            team.records()
                                .iter()
                                .all(|r| r.ticket_id != "t" || r.verdict == "rejected"),
                            "{case}"
                        );
                    }
                }
            }
            // Only what comes after everything was read for the last time is too late.
            match change {
                "head" => assert_eq!(changed, 0),
                _ => assert_eq!(changed, usual - 1, "{change}"),
            }
        }
    }

    #[test]
    fn what_was_left_undone_is_done_by_the_same_request() {
        let (team, checkpoint) = Team::beside();
        // As after the server was killed when it had written the head and not yet the ref.
        let refs = team.repo.store.root().join("refs");
        let files = || -> HashSet<_> {
            let files = std::fs::read_dir(&refs).unwrap();
            files.map(|f| f.unwrap().path()).collect()
        };
        let before = files();
        assert_eq!(team.ask(&checkpoint, Some("t")).status, 200);
        let tree = |oid: Option<String>| team.repo.store.get(&oid.unwrap()).unwrap();
        let tree = || tree(team.head()).str_field("treeHash").map(str::to_owned);
        let made = tree();
        let new: Vec<_> = files().difference(&before).cloned().collect();
        assert_eq!(new.len(), 1);
        std::fs::remove_file(&new[0]).unwrap();
        assert!(!team.agrees(&checkpoint, "t"));
        let done = team.ask(&checkpoint, Some("t"));
        assert_eq!(done.status, 200);
        assert!(team.agrees(&checkpoint, "t"));
        assert_eq!(tree(), made);
        let again = team.ask(&checkpoint, Some("t"));
        assert_eq!(body(&again), body(&done));
    }

    #[test]
    fn it_is_done_also_while_temporary_files_are_removed() {
        let team = Team::new();
        // The request that is being made, and none after the last.
        let current = AtomicUsize::new(1);
        thread::scope(|scope| {
            let checkpoint = team.now();
            scope.spawn(|| {
                let mut hit = 0;
                loop {
                    match current.load(Ordering::Relaxed) {
                        0 => break,
                        // Once for each request.
                        n if n == hit => thread::yield_now(),
                        n => {
                            let done = team.repo.store.remove_leftovers(Duration::ZERO);
                            if done.is_ok_and(|done| done.removed > 0) {
                                hit = n;
                            }
                        }
                    }
                }
            });
            let answers: Vec<_> = (1..=40)
                .map(|n| {
                    current.store(n, Ordering::Relaxed);
                    let ticket = n.to_string();
                    let answer = team.ask(&checkpoint, Some(&ticket));
                    (answer.status, team.agrees(&checkpoint, &ticket))
                })
                .collect();
            current.store(0, Ordering::Relaxed);
            assert_eq!(answers, [(200, true); 40]);
        });
    }

    #[test]
    fn who_may_not_integrate_leaves_no_record() {
        let team = Team::new();
        let low = generate_keypair().unwrap();
        let m = json!({ "type": "membership", "actorId": "human:low", "role": "reviewer",
            "publicKey": low.public_key, "issuedBy": "root", "createdAt": "t" });
        team.repo.store.put(&signed(m, "root", &team.root)).unwrap();
        let checkpoint = team.now();
        for (by, key) in [
            ("human:low", &low),
            ("human:m", &low),
            ("human:x", &team.key),
        ] {
            let refused = asking(by, key, &checkpoint, None)
                .may(&team.repo)
                .unwrap_err();
            assert_eq!(
                (refused.status, &body(&refused)["code"]),
                (422, &json!("role"))
            );
            assert_eq!(body(&refused)["verdict"], "rejected");
        }
        // The signature is that of this very request.
        let message = integrate_message("main", &checkpoint, Some("one"));
        for (ticket, message) in [
            (Some("two"), message.clone()),
            (None, message),
            (None, finalize_message("main", &checkpoint, None)),
        ] {
            let sig = sign_message(&team.key.private_key, &message).unwrap();
            let raw = json!({ "view": "main", "checkpoint": checkpoint, "by": "human:m",
                "ticketId": ticket, "sig": { "sig": sig } });
            let asked = Asked::read(Act::Integrate, raw.to_string().as_bytes()).unwrap();
            assert_eq!(asked.may(&team.repo).unwrap_err().status, 422);
        }
        assert!(team.records().is_empty());
        assert_eq!(team.head(), None);
        // What passed before and does not any more is refused all the same.
        let asked = asking("human:m", &team.key, &checkpoint, None);
        asked.may(&team.repo).unwrap();
        let end = team.membership(&team.key, "maintainer", Some("u"));
        team.repo.store.put(&end).unwrap();
        let refused = asked.judge(&team.repo, &|| false).unwrap().unwrap();
        assert_eq!(
            (refused.status, &body(&refused)["code"]),
            (422, &json!("role"))
        );
        assert_eq!((team.head(), team.records().len()), (None, 0));
    }

    #[test]
    fn a_member_may_ask_only_so_often() {
        let team = Team::new();
        let checkpoint = team.now();
        let asked = asking("human:m", &team.key, &checkpoint, None);
        for _ in 0..INTEGRATIONS_PER_MINUTE {
            asked.may(&team.repo).unwrap();
        }
        let refused = asked.may(&team.repo).unwrap_err();
        assert_eq!((refused.status, refused.retry_after), (429, Some(60)));
        let mut all = lock(&team.repo.integrations);
        assert!(all.count("human:other").is_ok());
    }

    #[test]
    fn a_member_leaves_only_so_many_records() {
        let team = Team::new();
        let checkpoint = team.now();
        assert_eq!(team.ask(&checkpoint, Some("done")).status, 200);
        team.protect(1);
        let next = {
            team.write("b.txt");
            team.now()
        };
        // Refused when it has its turn, which is on record.
        assert_eq!(team.ask(&next, Some("t")).status, 422);
        assert_eq!(team.repo.count_integrations("human:m").unwrap(), 2);
        assert_eq!(team.repo.count_integrations("human:x").unwrap(), 0);
        // One that is refused before leaves none.
        let asked = asking("human:x", &team.key, &next, Some("t"));
        assert!(asked.may(&team.repo).is_err());
        assert_eq!(team.records().len(), 2);

        let most = MEMBER_INTEGRATIONS - 2;
        *lock(&team.repo.integrations).by.get_mut("human:m").unwrap() += most;
        let refused = team.ask(&next, Some("t"));
        assert_eq!(refused.status, 413);
        assert_eq!(body(&refused)["limit"], "memberIntegrations");
        assert_eq!(team.records().len(), 2);
        // What was done is told all the same.
        assert_eq!(team.ask(&checkpoint, Some("done")).status, 200);
    }

    #[test]
    fn one_waits_for_its_checks_and_the_others_for_it() {
        let (team, checkpoint) = Team::beside();
        let head = team.head();
        team.protect_with(0, json!(["unit_test"]));
        let waits = team.ask(&checkpoint, Some("t"));
        assert_eq!(waits.status, 428);
        let told = body(&waits);
        assert_eq!(
            (&told["verdict"], &told["ticketId"]),
            (&json!("needs_evidence"), &json!("t"))
        );
        assert_eq!(told["requiredChecks"], json!(["unit_test"]));
        assert!(!told["missingLocally"].as_array().unwrap().is_empty());
        let made = told["integratedCheckpoint"].as_str().unwrap();
        let made = team.repo.store.get(made).unwrap();
        assert_eq!(made.str_field("treeHash"), told["treeHash"].as_str());
        let (oid, record) = team.repo.recorded("main", "t").unwrap().unwrap();
        assert_eq!(record.str_field("verdict"), Some("needs_evidence"));
        assert_eq!(told["integration"], json!(oid));

        let records = team.records().len();
        let queued = team.ask(&checkpoint, Some("other"));
        assert_eq!(queued.status, 202);
        let told = body(&queued);
        assert_eq!(
            (&told["verdict"], &told["behindTicket"]),
            (&json!("queued"), &json!("t"))
        );
        assert!(told["retryAfterMs"].as_u64().unwrap() >= 1000);
        assert_eq!((team.head(), team.records().len()), (head, records));
    }

    #[test]
    fn many_conflicts_are_told_in_short() {
        let conflict = |n: usize| Contention {
            key: format!("file:{n}"),
            reason: "r".into(),
            options: vec![Contestant {
                op: "operation_0".into(),
                actor: "human:a".into(),
                purpose: "p".repeat(1000),
            }],
            regions: None,
            prior_decisions: Vec::new(),
        };
        let conflicts: Vec<_> = (0..100).map(conflict).collect();
        let whole = conflict_within(&conflicts, Some("i"), usize::MAX);
        assert_eq!(body(&whole)["packet"]["conflicts"], json!(conflicts));
        assert_eq!(body(&whole).get("conflictTextOmitted"), None);
        for (max, all) in [(50_000, true), (5_000, false)] {
            let short = conflict_within(&conflicts, Some("i"), max);
            assert!(short.body.len() <= max);
            let short = body(&short);
            let told = short["packet"]["conflicts"].as_array().unwrap();
            assert_eq!(told.len() == 100, all);
            assert!(told.len() > 10);
            assert_eq!(told[9]["key"], "file:9");
            assert_eq!(told[9]["options"][0]["op"], "operation_0");
            assert_eq!(
                (&short["conflictTextOmitted"], &short["conflictCount"]),
                (&json!(true), &json!(100))
            );
        }
    }

    #[test]
    fn the_answer_about_a_ticket_is_only_so_large() {
        let team = Team::new();
        let keep = |ticket: &str, keys: usize, reason: usize| {
            let record = json!({ "type": "integration", "view": "main", "ticketId": ticket,
                "submittedCheckpoint": "c", "verdict": "conflict", "by": "human:m",
                "createdAt": "t", "conflictKeys": vec!["k".repeat(1000); keys],
                "reason": "r".repeat(reason) });
            let oid = team.repo.store.put(&record.into()).unwrap();
            team.repo
                .store
                .set_ref(&reference("main", ticket), &oid)
                .unwrap();
        };
        keep("small", 3, 1);
        keep("keys", 2000, 1);
        keep("reason", 1, 2 << 20);
        let get = |ticket: &str| team.repo.integration("main", ticket).unwrap();
        let small = body(&get("small"));
        assert_eq!(small["conflictKeys"].as_array().unwrap().len(), 3);
        assert_eq!(small.get("conflictKeysOmitted"), None);
        let keys = body(&get("keys"));
        assert_eq!(
            (&keys["verdict"], &keys["conflictKeysOmitted"]),
            (&json!("conflict"), &json!(true))
        );
        assert_eq!(keys.get("conflictKeys"), None);
        assert_eq!(get("reason").status, 422);
        for ticket in ["none", "", "../x", &"x".repeat(1000)] {
            assert_eq!(get(ticket).status, 404);
        }
        for ticket in ["small", "keys", "reason"] {
            assert!(get(ticket).body.len() <= INTEGRATION_BYTES);
        }
    }
}
