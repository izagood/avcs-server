//! The repositories under the data directory: `<data>/<org>/<repo>/.avcs`.
//!
//! In each `.avcs` that this server made lies [`MARK`]. One without it was made by another program
//! and is not opened, until somebody has it taken over by [`adopt`].

use std::collections::BTreeMap;
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use avcs_core::identity::PublicKey;
use avcs_store::ObjectStore;

use crate::repo::{Repo, lock};

/// The file in `.avcs` that says that this server made a repository, or took it over. As it is in
/// there, it cannot be left behind for an `.avcs` that somebody makes later.
pub const MARK: &str = "avcs-server.json";
/// Where a new `.avcs` is made, before it is moved to its place with the mark in it.
const NEW: &str = ".avcs-server.new";
const MARK_TEXT: &str = "{\"format\":1}\n";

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
    mark(&new)?;
    fs::rename(&new, dir.join(".avcs"))?;
    File::open(dir)?.sync_all()
}

/// Leave the mark in `avcs`. One that is cut off does not count.
fn mark(avcs: &Path) -> io::Result<()> {
    let mut mark = File::create(avcs.join(MARK))?;
    mark.write_all(MARK_TEXT.as_bytes())?;
    mark.sync_all()?;
    File::open(avcs)?.sync_all()
}

fn is_marked(dir: &Path) -> bool {
    fs::read(dir.join(".avcs").join(MARK)).is_ok_and(|mark| mark == MARK_TEXT.as_bytes())
}

/// Whether there is a directory, and not a link to one.
fn is_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

fn open(dir: &Path, roots: &[PublicKey]) -> Result<Repo, String> {
    if !is_dir(&dir.join(".avcs")) || !is_marked(dir) {
        return Err("another program made it. `avcs-server adopt` takes it over".into());
    }
    check(dir, roots)
}

/// Take over the repository `name`, `<org>/<repo>`, that another program made: check it like at
/// every start, and leave the mark if it passes. If this fails or is killed, the repository is not
/// served, and this can be called again. No other program may use the data directory meanwhile, nor
/// write to the repository ever after.
///
/// A revocation counts only if a root signed it. If there is another one for a key that would still
/// count, this fails, unless `ignore_unsigned`: somebody has to decide whether it is genuine.
pub fn adopt(
    data: &Path,
    roots: &[PublicKey],
    name: &str,
    ignore_unsigned: bool,
) -> Result<(), String> {
    let parts = name.split_once('/');
    let (org, repo) = parts
        .filter(|(org, repo)| is_name(org) && is_name(repo))
        .ok_or("the name of a repository is <org>/<repo>")?;
    let org = data.join(org);
    let dir = org.join(repo);
    if ![&org, &dir, &dir.join(".avcs")]
        .into_iter()
        .all(|d| is_dir(d))
    {
        return Err(format!(
            "there is no directory {}",
            dir.join(".avcs").display()
        ));
    }
    let _lock = take(data)?;
    if is_marked(&dir) {
        return Ok(());
    }
    let repo = check(&dir, roots)?;
    let members = repo.members().map_err(|e| e.to_string())?;
    if !members.doubts.is_empty() && !ignore_unsigned {
        let (n, few) = (members.doubts.len(), members.doubts.iter().take(20));
        let few: Vec<_> = few.map(String::as_str).collect();
        return Err(format!(
            "{n} revocations are not signed by a root, and their keys would still count: {}. \
             See \"Take over a repository\" in the README",
            few.join(", ")
        ));
    }
    mark(&dir.join(".avcs")).map_err(|e| at(&dir, e))
}

/// Repair and check the repository in `dir`, and open it if nothing in it is damaged. Nobody else
/// may write to it meanwhile.
fn check(dir: &Path, roots: &[PublicKey]) -> Result<Repo, String> {
    let store = ObjectStore::new(dir).with_roots(roots.iter().copied());
    store.init().map_err(|e| e.to_string())?;
    // Nobody else writes: this server holds the data directory and takes no requests yet.
    let left = store
        .remove_leftovers(Duration::ZERO)
        .map_err(|e| format!("cleaning up failed: {e}"))?;
    let compared = store
        .compare_copies()
        .map_err(|e| format!("comparing copies failed: {e}"))?;
    if let Some(first) = compared.lost.first.first() {
        let n = compared.lost.count;
        return Err(format!("{n} may have lost their signature, first {first}"));
    }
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
    // It was just seen to that the best copy is read, and who is a member rests on that.
    if let Some(oid) = report
        .outranked
        .iter()
        .find(|o| o.starts_with("membership_"))
    {
        return Err(format!("{oid} has a better copy that is not read"));
    }
    let name = dir.display();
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
    let repo = Repo::new(store, roots.to_vec()).map_err(|e| e.to_string())?;
    repo.tell_of_cut_off_pack().map_err(|e| e.to_string())?;
    let members = repo.members().map_err(|e| e.to_string())?;
    let doubts = members.doubts.iter();
    let doubts = doubts.map(|oid| {
        format!("{oid} revokes a key that still counts, as no root key signed it. Sign it again")
    });
    crate::log_first("warning", &name, doubts);
    let unverified = members.unverified.iter();
    let unverified = unverified.map(|oid| {
        format!(
            "{oid} has no effect, as no root key signed it. Get it again from who may have a signed \
             copy, or sign it again if it is a revocation"
        )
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
