//! The repositories under the data directory: `<data>/<org>/<repo>/.avcs`.
//!
//! Next to each `.avcs` that this server made lies [`MARK`]. One without it was made by another
//! program and is not opened.

use std::collections::BTreeMap;
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use avcs_core::identity::PublicKey;
use avcs_store::ObjectStore;

use crate::repo::{Repo, lock};

/// The file that says that this server made a repository.
pub const MARK: &str = ".avcs-server.json";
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
        let at = |path: &Path, e: io::Error| format!("{}: {e}", path.display());
        fs::create_dir_all(data).map_err(|e| at(data, e))?;
        let path = data.join(".avcs-server.lock");
        let lock = File::create(&path).map_err(|e| at(&path, e))?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => format!("{}: another server uses it", data.display()),
            TryLockError::Error(e) => at(&path, e),
        })?;
        check_file_system(data)?;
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

/// Leave the mark before there is a store, so that a store without it is never ours.
fn create(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut mark = File::create(dir.join(MARK))?;
    mark.write_all(MARK_TEXT.as_bytes())?;
    mark.sync_all()?;
    File::open(dir)?.sync_all()?;
    fs::create_dir(dir.join(".avcs"))
}

fn open(dir: &Path, roots: &[PublicKey]) -> Result<Repo, String> {
    let mark = fs::read_to_string(dir.join(MARK)).unwrap_or_default();
    let avcs = fs::symlink_metadata(dir.join(".avcs")).map_err(|e| e.to_string())?;
    if mark != MARK_TEXT || !avcs.is_dir() {
        return Err("another program made it, and taking it over is not supported yet".into());
    }
    let store = ObjectStore::new(dir).with_roots(roots.iter().copied());
    store.init().map_err(|e| e.to_string())?;
    // Nobody else writes: this server holds the data directory and takes no requests yet.
    let left = store
        .remove_leftovers(Duration::ZERO)
        .map_err(|e| format!("cleaning up failed: {e}"))?;
    let report = store.fsck(true).map_err(|e| format!("fsck failed: {e}"))?;
    if let Some(first) = report.corrupt.first() {
        let n = report.corrupt.len();
        return Err(format!(
            "fsck found {n} damaged, first {}: {}",
            first.oid, first.reason
        ));
    }
    let name = dir.display();
    let repaired = report.ops_missing_from_log.len() + report.objects_missing_from_log.len();
    if left.removed + repaired > 0 {
        let removed = left.removed;
        crate::log(
            "info",
            format_args!(
                "{name}: {removed} files of a killed server removed, {repaired} log entries added"
            ),
        );
    }
    let repo = Repo::new(store, roots.to_vec()).map_err(|e| e.to_string())?;
    repo.tell_of_cut_off_pack().map_err(|e| e.to_string())?;
    for oid in repo.members().map_err(|e| e.to_string())?.unverified {
        crate::log(
            "warning",
            format_args!(
                "{name}: {oid} has no effect, as no root key signed it. If it is a revocation, sign it again"
            ),
        );
    }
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
