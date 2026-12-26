//! The repositories under the data directory: `<data>/<org>/<repo>/.avcs`.
//!
//! In each `.avcs` that this server made lies [`MARK`]. One without it was made by another program
//! and is not opened, until somebody has it taken over by [`adopt`].

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Display;
use std::fs::{self, File, TryLockError};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use avcs_core::identity::PublicKey;
use avcs_core::{Value, compute_oid};
use avcs_store::membership::Admins;
use avcs_store::{FsckReport, ObjectStore, StoreError};
use serde_json::{Value as Json, json};

use crate::limits::ACTOR_ID_BYTES;
use crate::members::{
    Decided, Members, Question, is_endorsed, is_revocation, is_usable, signature, unusual_names,
};
use crate::refs;
use crate::repo::{Repo, is_oid, lock};

/// The file in `.avcs` that says that this server made a repository, or took it over. As it is in
/// there, it cannot be left behind for an `.avcs` that somebody makes later.
pub const MARK: &str = "avcs-server.json";
/// Where a new `.avcs` is made, before it is moved to its place with the mark in it.
const NEW: &str = ".avcs-server.new";

/// Whether `name` can be an org or a repository: one path segment, and not a hidden file.
pub fn is_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// What there is under a name.
#[derive(Debug, Clone)]
pub enum Found {
    /// An open repository.
    Open(Arc<Repo>),
    /// One that is not served until a person looked at it.
    Closed,
    /// Nothing.
    Nothing,
}

/// All repositories. The data directory belongs to one server at a time.
#[derive(Debug)]
pub struct Repos {
    data: PathBuf,
    roots: Vec<PublicKey>,
    known: Mutex<BTreeMap<String, Found>>,
    _lock: File,
}

impl Repos {
    /// Take the data directory, and repair and check every repository in it. This can take more
    /// than a minute after a crash, as locks of the dead have to expire. No request may be taken
    /// before it returns.
    pub fn open(data: &Path, roots: &[PublicKey]) -> Result<Self, String> {
        fs::create_dir_all(data).map_err(|e| at(data, e))?;
        let lock = take(data)?;
        let mut known = BTreeMap::new();
        for org in names(data).map_err(|e| at(data, e))? {
            let org_dir = data.join(&org);
            for repo in names(&org_dir).map_err(|e| at(&org_dir, e))? {
                let dir = org_dir.join(&repo);
                if fs::symlink_metadata(dir.join(".avcs")).is_err() {
                    continue;
                }
                let name = format!("{org}/{repo}");
                let found = match open(&dir, roots) {
                    Ok(repo) => Found::Open(Arc::new(repo)),
                    Err(e) => {
                        crate::log("error", format_args!("{name} is not served: {e}"));
                        Found::Closed
                    }
                };
                known.insert(name, found);
            }
        }
        Ok(Self {
            data: data.to_owned(),
            roots: roots.to_vec(),
            known: Mutex::new(known),
            _lock: lock,
        })
    }

    /// The root keys.
    pub fn roots(&self) -> &[PublicKey] {
        &self.roots
    }

    /// All that are open, by name.
    pub fn all_open(&self) -> Vec<(String, Arc<Repo>)> {
        let known = lock(&self.known);
        let open = known.iter().filter_map(|(name, found)| match found {
            Found::Open(repo) => Some((name.clone(), repo.clone())),
            _ => None,
        });
        open.collect()
    }

    /// Whether any repository is not served.
    pub fn has_closed(&self) -> bool {
        let known = lock(&self.known);
        known.values().any(|found| matches!(found, Found::Closed))
    }

    /// Do not serve a repository any more, until the next start.
    pub(crate) fn close(&self, name: &str) {
        lock(&self.known).insert(name.to_owned(), Found::Closed);
    }

    /// Look up `<org>/<repo>`.
    pub fn find(&self, name: &str) -> Found {
        lock(&self.known)
            .get(name)
            .cloned()
            .unwrap_or(Found::Nothing)
    }

    /// Open `<org>/<repo>`, whose parts are [names](is_name), and make it if there is none.
    pub fn find_or_create(&self, name: &str) -> Result<Found, String> {
        // Held all along, so that two requests do not make the same one.
        let mut known = lock(&self.known);
        if let Some(found) = known.get(name) {
            return Ok(found.clone());
        }
        let dir = self.data.join(name);
        if fs::symlink_metadata(dir.join(".avcs")).is_ok() {
            return Err("it appeared while the server was running; restart the server".into());
        }
        create(&dir).map_err(|e| e.to_string())?;
        let found = Found::Open(Arc::new(open(&dir, &self.roots)?));
        known.insert(name.to_owned(), found.clone());
        Ok(found)
    }
}

/// The names of orgs or repositories in a directory.
fn names(dir: &Path) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().into_string().ok().filter(|n| is_name(n));
        out.extend(name.filter(|_| entry.path().is_dir()));
    }
    out.sort();
    Ok(out)
}

fn at(path: &Path, e: io::Error) -> String {
    format!("{}: {e}", path.display())
}

/// Take the data directory, for as long as the file is held.
fn take(data: &Path) -> Result<File, String> {
    let path = data.join(".avcs-server.lock");
    let lock = File::create(&path).map_err(|e| at(&path, e))?;
    lock.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => format!("{}: another server uses it", data.display()),
        TryLockError::Error(e) => at(&path, e),
    })?;
    check_file_system(data)?;
    Ok(lock)
}

/// Make an `.avcs` that has the mark from the beginning.
fn create(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let new = dir.join(NEW);
    match fs::remove_dir_all(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    fs::create_dir(&new)?;
    mark(&new, &Decided::default())?;
    fs::rename(&new, dir.join(".avcs"))?;
    File::open(dir)?.sync_all()
}

/// Leave the mark in `avcs`, with what was decided about the memberships in there.
fn mark(avcs: &Path, decided: &Decided) -> io::Result<()> {
    let mut mark = json!({ "format": 1 });
    for (name, oids) in [("counted", &decided.counted), ("ignored", &decided.ignored)] {
        if !oids.is_empty() {
            mark[name] = json!(oids);
        }
    }
    let new = avcs.join(format!("{MARK}.new"));
    let mut file = File::create(&new)?;
    file.write_all(format!("{mark}\n").as_bytes())?;
    file.sync_all()?;
    fs::rename(new, avcs.join(MARK))?;
    File::open(avcs)?.sync_all()
}

/// What the mark in `avcs` says, or `None` if there is none that this version understands.
fn read_mark(avcs: &Path) -> Option<Decided> {
    let mark: Json = serde_json::from_slice(&fs::read(avcs.join(MARK)).ok()?).ok()?;
    let mut mark = mark.as_object()?.clone();
    let mut oids = |name| match mark.remove(name) {
        None => Some(BTreeSet::new()),
        Some(oids) => serde_json::from_value(oids).ok(),
    };
    let (counted, ignored) = (oids("counted")?, oids("ignored")?);
    let is_known = mark.remove("format") == Some(json!(1)) && mark.is_empty();
    is_known.then_some(Decided { counted, ignored })
}

/// Whether there is a directory, and not a link to one.
fn is_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// What a person says about the memberships of a repository that is taken over.
#[derive(Debug, Clone, Default)]
pub struct Decisions {
    decided: Decided,
    /// Memberships and revocations that a root signed, to be stored first.
    memberships: Vec<Value>,
}

impl Decisions {
    /// Read `{ "ignore": [oid], "count": [oid], "store": [membership] }`; each may be missing.
    pub fn parse(text: &str) -> Result<Self, String> {
        let file = Value::from_json(text).map_err(|e| e.to_string())?;
        let mut file = file.as_obj().ok_or("it is no JSON object")?.clone();
        let mut list = |name: &str| match file.remove(name) {
            None => Ok(Vec::new()),
            Some(Value::Arr(items)) => Ok(items),
            Some(_) => Err(format!("`{name}` is no list")),
        };
        let oids = |name: &str, items: Vec<Value>| -> Result<BTreeSet<String>, String> {
            let oids = items.iter().map(|oid| oid.as_str().map(str::to_owned));
            oids.collect::<Option<_>>()
                .ok_or_else(|| format!("`{name}` is no list of oids"))
        };
        let decided = Decided {
            ignored: oids("ignore", list("ignore")?)?,
            counted: oids("count", list("count")?)?,
        };
        let memberships = list("store")?;
        if let Some(name) = file.keys().next() {
            return Err(format!("{name:?} is not known"));
        }
        Ok(Self {
            decided,
            memberships,
        })
    }
}

/// Why a repository is not opened.
#[derive(Debug)]
enum Refused {
    /// Somebody has to decide about these first.
    Open(Vec<Question>),
    Other(String),
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Self::Other(why)
    }
}

fn open(dir: &Path, roots: &[PublicKey]) -> Result<Repo, String> {
    let avcs = dir.join(".avcs");
    let decided = read_mark(&avcs).filter(|_| is_dir(&avcs));
    let decided = decided.ok_or("another program made it. `avcs-server adopt` takes it over")?;
    check(dir, roots, &decided, None).map_err(|e| match e {
        Refused::Other(why) => why,
        Refused::Open(questions) => format!(
            "another program wrote to it, and somebody has to decide about {} memberships. \
             `avcs-server adopt` names them",
            questions.len()
        ),
    })
}

/// Take over the repository `name`, `<org>/<repo>`, that another program made: check it like at
/// every start, and leave the mark if it passes. If this fails or is killed, the repository is not
/// served, and this can be called again. No other program may use the data directory meanwhile, nor
/// write to the repository ever after.
///
/// This server counts memberships by other rules than the reference implementation. If one would
/// give somebody more here than there, this fails and names all of them, until `decisions` settle
/// each. Before that it changes no ref and evicts no blob.
pub fn adopt(
    data: &Path,
    roots: &[PublicKey],
    name: &str,
    decisions: &Decisions,
) -> Result<(), String> {
    let parts = name.split_once('/');
    let (org, repo) = parts
        .filter(|(org, repo)| is_name(org) && is_name(repo))
        .ok_or("the name of a repository is <org>/<repo>")?;
    let org = data.join(org);
    let dir = org.join(repo);
    let avcs = dir.join(".avcs");
    if ![&org, &dir, &avcs].into_iter().all(|d| is_dir(d)) {
        return Err(format!("there is no directory {}", avcs.display()));
    }
    let _lock = take(data)?;
    let mut decided = read_mark(&avcs).unwrap_or_default();
    let new = &decisions.decided;
    decided.ignored.extend(new.ignored.iter().cloned());
    decided.counted.extend(new.counted.iter().cloned());
    for m in &decisions.memberships {
        let oid = signature("membership", m).map(|(oid, _)| oid);
        let is_membership = m.str_field("type") == Some("membership");
        let oid = oid.filter(|_| is_membership && is_endorsed(roots, m) && is_usable(m));
        let oid = oid.ok_or("`store` has something that is no membership signed by a root")?;
        if !is_revocation(m) {
            decided.counted.insert(oid);
        }
    }
    match check(&dir, roots, &decided, Some(decisions)) {
        Ok(_) => Ok(()),
        Err(Refused::Other(why)) => Err(why),
        Err(Refused::Open(questions)) => {
            let mut why = format!(
                "somebody has to decide about {} memberships, see \"Decide about memberships\" in \
                 the README:",
                questions.len()
            );
            for question in questions {
                why.push_str(&format!("\n  {question}"));
            }
            Err(why)
        }
    }
}

/// See to it that no membership is left that somebody has to decide about, once those in
/// `decisions` are stored. This only reads. It looks at all copies of each membership, so it does
/// not matter whether the best one is read yet. Returns the memberships.
fn settle(
    store: &ObjectStore,
    roots: &[PublicKey],
    decided: &Decided,
    decisions: Option<&Decisions>,
) -> Result<Members, Refused> {
    let text = |e: StoreError| e.to_string();
    let more = decisions.map_or(&[][..], |d| &d.memberships);
    let unverified = Admins::load(store).map_err(text)?.unverified;
    let unverified: HashSet<_> = unverified.into_iter().collect();
    let endorsed = |oid: &str| !unverified.contains(oid);
    let members = Members::load_with(store, roots, decided, more, endorsed).map_err(text)?;
    if let Some(Decisions { decided: new, .. }) = decisions {
        if let Some(oid) = new
            .ignored
            .iter()
            .find(|o| !members.is_unsigned_revocation(o))
        {
            return Err(
                format!("`ignore` has {oid}, which is no revocation without a root").into(),
            );
        }
        if let Some(oid) = new.counted.iter().find(|o| !members.is_grant(o)) {
            let why = "which gives no role: it is not there, not signed by a root, or revoked";
            return Err(format!("`count` has {oid}, {why}").into());
        }
    }
    let taken_over = read_mark(store.root()).is_some();
    let questions = members
        .questions(store, decided, taken_over)
        .map_err(text)?;
    match questions.is_empty() {
        true => Ok(members),
        false => Err(Refused::Open(questions)),
    }
}

/// Check everything in a store.
fn fsck(store: &ObjectStore) -> Result<FsckReport, String> {
    let report = store.fsck(true).map_err(|e| format!("fsck failed: {e}"))?;
    if report.is_damaged() {
        let corrupt = report.corrupt.iter();
        let first = corrupt.map(|c| format!("{}: {}", c.oid, c.reason));
        let lost = report.lost.first.iter();
        let first = first.chain(lost.map(|oid| format!("{oid}: it may have lost its signature")));
        return Err(format!(
            "fsck found {} damaged, first {}",
            report.corrupt.len() + report.lost.count,
            first.take(1).collect::<String>()
        ));
    }
    Ok(report)
}

/// See to it that every membership is there that the object log names: a missing one may be a
/// revocation. An object is logged once it is stored, and a membership is never deleted. Those in
/// `more` are there, too.
fn look_for_memberships(
    store: &ObjectStore,
    name: &dyn Display,
    more: &[String],
) -> Result<(), String> {
    let path = store.root().join("objlog");
    let log = match File::open(&path) {
        // It is written whole when it is first read.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        log => log.map_err(|e| at(&path, e))?,
    };
    let mut missing = BTreeSet::new();
    for line in BufReader::new(log).split(b'\n') {
        let line = String::from_utf8(line.map_err(|e| at(&path, e))?).ok();
        // Two lines run into one where the first was cut short, and that can look like an oid.
        let is_whole = |l: &String| {
            l.rsplit_once('_')
                .is_some_and(|(kind, _)| kind == "membership")
        };
        missing.extend(line.filter(|l| is_whole(l) && is_oid(l)));
    }
    let stored = store.list_oids(Some("membership"));
    for oid in stored.map_err(|e| e.to_string())?.iter().chain(more) {
        missing.remove(oid);
    }
    let Some(first) = missing.first() else {
        return Ok(());
    };
    let why = "the object log names it, but it is not there. It may be a revocation";
    let lines = missing.iter().map(|oid| format!("{oid}: {why}"));
    crate::log_first("error", name, lines);
    let n = missing.len();
    Err(format!(
        "{n} memberships are missing, first {first}. See \"Repair a damaged pack\" in the README"
    ))
}

/// The memberships with a file of their own, in its place or next to it, where a pack that was cut off
/// left it. If that cannot be read, or is not in its place, cleaning up may put it right.
fn loose_memberships(store: &ObjectStore) -> Result<Vec<String>, String> {
    let dir = store.root().join("objects");
    let look = || -> io::Result<Vec<String>> {
        let mut found = Vec::new();
        for shard in fs::read_dir(&dir)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(shard.path())? {
                let name = file?.file_name();
                let name = name.to_str().and_then(|n| n.split_once(".json"));
                let name = name.filter(|(oid, more)| {
                    let is_ours = more.is_empty() || more.starts_with(".tmp.old-");
                    is_ours && oid.starts_with("membership_") && is_oid(oid)
                });
                found.extend(name.map(|(oid, _)| oid.to_owned()));
            }
        }
        Ok(found)
    };
    look().map_err(|e| at(&dir, e))
}

/// See to it that all memberships are there before anything is cleaned up, as that decides between
/// copies by who is a member. Those in `more` are about to be stored.
fn look_before_cleaning(
    store: &ObjectStore,
    name: &dyn Display,
    more: &[Value],
) -> Result<(), String> {
    let mut there = loose_memberships(store)?;
    let more = more.iter().filter_map(|m| signature("membership", m));
    there.extend(more.map(|(oid, _)| oid));
    look_for_memberships(store, name, &there)?;
    let there: HashSet<_> = there.into_iter().collect();
    let text = |e: StoreError| e.to_string();
    for oid in store.list_oids(Some("membership")).map_err(text)? {
        if there.contains(&oid) {
            continue;
        }
        let m = match store.get(&oid) {
            Err(StoreError::Corrupt { .. }) if store.unread(&oid).map_err(text)?.is_some() => {
                continue;
            }
            m => m.map_err(text)?,
        };
        let content = m.as_obj().and_then(|m| compute_oid("membership", m).ok());
        if content.as_ref() != Some(&oid) {
            return Err(format!("the content of {oid} is another one"));
        }
    }
    Ok(())
}

/// Name the members and authors with a name that this server gives no new member. They stay.
fn tell_of_names(store: &ObjectStore, name: &dyn Display) -> Result<(), String> {
    let names = unusual_names(store).map_err(|e| e.to_string())?;
    if names.is_empty() {
        return Ok(());
    }
    crate::log(
        "warning",
        format_args!(
            "{name}: {} names of members or authors take more than {ACTOR_ID_BYTES} bytes or have \
             control characters. They stay, but no new member can have such a name",
            names.len()
        ),
    );
    let lines = names.iter().map(|(actor, oid)| {
        let (start, bytes) = (crate::shown(actor), actor.len());
        format!("the name {start} of {bytes} bytes is in {oid}")
    });
    crate::log_first("warning", name, lines);
    Ok(())
}

/// Repair and check the repository in `dir`, and open it if nothing in it is damaged and nothing is
/// left to decide. Nobody else may write to it meanwhile. With `decisions`, take it over.
fn check(
    dir: &Path,
    roots: &[PublicKey],
    decided: &Decided,
    decisions: Option<&Decisions>,
) -> Result<Repo, Refused> {
    let store = ObjectStore::new(dir).with_roots(roots.iter().copied());
    store.init().map_err(|e| e.to_string())?;
    // First of all, as which copy of an object is the best depends on who counts. If a membership
    // cannot be read, what follows may repair that, or tells why not.
    if let Err(Refused::Open(questions)) = settle(&store, roots, decided, decisions) {
        return Err(Refused::Open(questions));
    }
    let name = dir.display();
    let more = decisions.map_or(&[][..], |d| &d.memberships);
    if let Err(why) = look_before_cleaning(&store, &name, more) {
        // Damage tells more, as it may be why.
        fsck(&store)?;
        return Err(why.into());
    }
    // Nobody else writes: this server holds the data directory and takes no requests yet.
    let left = store
        .remove_leftovers(Duration::ZERO)
        .map_err(|e| format!("cleaning up failed: {e}"))?;
    if let Some(more) = decisions.map(|d| &d.memberships).filter(|m| !m.is_empty()) {
        // Nothing may be stored before it is known that nothing is damaged.
        fsck(&store)?;
        settle(&store, roots, decided, decisions)?;
        let puts = store.put_many(more).map_err(|e| e.to_string())?;
        if let Some(put) = puts.iter().find(|put| put.unreadable) {
            return Err(format!("the stored copy of {} is damaged", put.oid).into());
        }
    }
    let compared = store
        .compare_copies()
        .map_err(|e| format!("comparing copies failed: {e}"))?;
    if let Some(first) = compared.lost.first.first() {
        let n = compared.lost.count;
        return Err(format!("{n} may have lost their signature, first {first}").into());
    }
    let report = fsck(&store)?;
    // It was just seen to that the best copy is read, and who is a member rests on that.
    if let Some(oid) = report
        .outranked
        .iter()
        .find(|o| o.starts_with("membership_"))
    {
        return Err(format!("{oid} has a better copy that is not read").into());
    }
    // Now that everything is in its place, and before any ref changes or a blob is evicted.
    look_for_memberships(&store, &name, &[])?;
    // Once more, as there may be memberships that were not seen before. Nothing after this makes
    // others appear.
    let members = settle(&store, roots, decided, decisions)?;
    let repaired = report.ops_missing_from_log.len() + report.objects_missing_from_log.len();
    if left.removed + repaired + compared.replaced > 0 {
        let (removed, replaced) = (left.removed, compared.replaced);
        crate::log(
            "info",
            format_args!(
                "{name}: {removed} files of a killed server removed, {repaired} log entries added, \
                 {replaced} objects have a better copy now"
            ),
        );
    }
    if !report.foreign.is_empty() {
        let n = report.foreign.count;
        crate::log(
            "warning",
            format_args!(
                "{name}: {n} files or records are no objects to this server and are left out"
            ),
        );
        let first = report.foreign.first.iter();
        let first = first.map(|c| format!("{} is left out: {}", c.oid, c.reason));
        crate::log_first("warning", &name, first);
    }
    if read_mark(store.root()).is_some() {
        let mut changed = Vec::new();
        for (actor, (member, oid)) in members.refs() {
            let named = refs::read(&store, &member).map_err(|e| e.to_string())?;
            let is_kept = refs::is_kept(&member);
            if named.as_deref() != Some(oid) && (is_kept || named.is_some()) {
                let named = named.as_deref().unwrap_or("nothing");
                let becomes = match is_kept {
                    true => format!("set to {oid}"),
                    false => format!("removed, as {oid} counts"),
                };
                let actor = crate::shown(actor);
                changed.push(format!(
                    "the ref member:<actor> of {actor} points at {named}, and is {becomes}. This can be if the \
                     server was killed, the root keys changed, or somebody just decided about \
                     memberships. Otherwise another program changed it: ask an admin which keys \
                     and roles are right, and let the root revoke the others"
                ));
            }
        }
        crate::log_first("warning", &name, changed.into_iter());
    }
    crate::log_first("warning", &name, members.without_ref(|_| true).into_iter());
    if decisions.is_some() {
        tell_of_names(&store, &name)?;
    }
    // Before any ref changes: from then on they are no longer what the other program left.
    if decisions.is_some() && read_mark(store.root()).as_ref() != Some(decided) {
        mark(store.root(), decided).map_err(|e| at(store.root(), e))?;
    }
    let repo = Repo::new(store, roots.to_vec(), decided.clone()).map_err(|e| e.to_string())?;
    repo.tell_of_cut_off_pack().map_err(|e| e.to_string())?;
    let members = repo.members().map_err(|e| e.to_string())?;
    // Told, and no reason to close it: the keys that this leaves in doubt were asked about above.
    let found = &report.unverified.first;
    let named: HashSet<_> = found.iter().map(|m| &m.oid).collect();
    let others = members.unverified.iter().filter(|oid| !named.contains(oid));
    let others = others.map(|oid| (oid, false, false));
    let found = found.iter().map(|m| (&m.oid, m.endorsed, m.revocation));
    let unverified = found.chain(others).map(|(oid, endorsed, revocation)| {
        let why = match endorsed {
            true => {
                "though a root key signed it: it names no member or role, or a key that cannot be \
                 used. Let the root make another one"
            }
            false => {
                "as no root key signed it. Get it again from who may have a signed copy, or sign it \
                 again if it is a revocation"
            }
        };
        let more = match revocation {
            true => ". It says that a key is revoked, which may still count",
            false => "",
        };
        format!("{oid} has no effect, {why}{more}")
    });
    crate::log_first("warning", &name, unverified);
    Ok(repo)
}

/// The store needs hard links, and to swap two files at once. Without them, copies of signed
/// objects can be lost.
fn check_file_system(data: &Path) -> Result<(), String> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    let (a, b) = (data.join(".avcs-server.a"), data.join(".avcs-server.b"));
    let clean = || [&a, &b].map(|f| _ = fs::remove_file(f));
    let probe = || -> io::Result<bool> {
        fs::write(&a, "a")?;
        fs::hard_link(&a, &b)?;
        fs::remove_file(&b)?;
        fs::write(&b, "b")?;
        renameat_with(CWD, &a, CWD, &b, RenameFlags::EXCHANGE)?;
        Ok(fs::read(&a)? == b"b" && fs::read(&b)? == b"a")
    };
    clean();
    let result = probe();
    clean();
    let why = match result {
        Ok(true) => return Ok(()),
        Ok(false) => "swapping two files does not work".to_owned(),
        Err(e) => e.to_string(),
    };
    Err(format!(
        "{}: this file system lacks hard links or swapping of files ({why}). Use a local disk or \
         a Docker volume",
        data.display()
    ))
}
