//! What the server does to its repositories on its own: packing, and looking for objects that
//! nobody vouches for any more.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use avcs_store::{Packed, StoreError};

use crate::errors::{Failure, Kind};
use crate::limits::{PACK, PACK_PAUSE, PACKS_AT_ONCE};
use crate::members::Members;
use crate::repo::{Repo, SIGNED, confirmed, lock};
use crate::repos::Repos;

/// How often the server looks whether there is something to do.
pub const EVERY: Duration = Duration::from_secs(60);
/// How long it waits after a pack that failed.
const AGAIN: Duration = Duration::from_secs(600);
/// Lies next to `.avcs` during a pack, so that the next start can tell of one that was cut off.
const PACKING: &str = ".avcs-server.packing";

/// What is known about a repository since the last look.
#[derive(Debug, Default)]
pub(crate) struct Upkeep {
    /// The write that the last look saw.
    seen: Option<u64>,
    /// When the last pack failed, if it did.
    failed: Option<Instant>,
    /// Whether the last look left something to pack.
    more: bool,
    /// The files of the packs that were there. A pack is never deleted.
    packs: BTreeSet<String>,
    /// The revocations at the last look for unconfirmed objects.
    revoked: Vec<String>,
    /// Objects whose stored copy is not signed by a member of now.
    unconfirmed: Arc<Vec<String>>,
}

impl Repos {
    /// Look after every repository once. Repositories with `after` loose objects are packed.
    pub fn look_after(&self, after: Option<usize>) {
        for (name, repo) in self.all_open() {
            repo.look_after(&name, after);
        }
    }
}

impl Repos {
    /// See to it that every repository goes by the memberships that are there. This is apart from
    /// [`look_after`](Self::look_after), so that it does not wait for packs.
    pub fn look_at_members(&self) {
        for (name, repo) in self.all_open() {
            if let Err(e) = repo.look_at_members(&name) {
                crate::log("error", format_args!("{name}: {e}"));
            }
        }
    }
}

impl Repos {
    /// Begin no further pack, as the server ends. The one that is being made is finished.
    pub fn stop_packing(&self) {
        for (_, repo) in self.all_open() {
            repo.ending.store(true, Ordering::Relaxed);
        }
    }
}

impl Repos {
    /// Have the best copy of each object read, in the repositories that got memberships.
    pub fn compare_copies(&self) {
        for (name, repo) in self.all_open() {
            match repo.compare_copies() {
                Ok(false) => {}
                Ok(true) => {
                    let why =
                        "a copy of an object is damaged, and none that is left has a signature";
                    crate::log(
                        "error",
                        format_args!("{name} is not served any more: {why}"),
                    );
                    self.close(&name);
                }
                Err(e) => crate::log("error", format_args!("{name}: {e}")),
            }
        }
    }
}

impl Repos {
    /// Count what each member takes up in the repositories where that was not done since the start.
    pub fn count_usage(&self) {
        for (name, repo) in self.all_open() {
            if let Err(e) = repo.count_usage() {
                crate::log("error", format_args!("{name}: {e}"));
            }
        }
    }
}

impl Repo {
    /// Whether the last pack failed.
    pub fn pack_failed(&self) -> bool {
        lock(&self.upkeep).failed.is_some()
    }

    /// The objects whose stored copy was signed with a key that is revoked by now. They stay, as
    /// what a member did before stays; a copy that another key signed takes their place.
    pub fn unconfirmed(&self) -> Arc<Vec<String>> {
        lock(&self.upkeep).unconfirmed.clone()
    }

    /// Read the memberships again if there are others than those that were read last.
    pub(crate) fn look_at_members(&self, name: &str) -> Result<(), Failure> {
        if self.has_all_members()? {
            return Ok(());
        }
        // Again, as one may just have been on its way.
        let _alone = lock(&self.writing);
        if self.has_all_members()? {
            return Ok(());
        }
        lock(&self.members).forget();
        // Whatever rests on them is looked at again, too.
        self.wake();
        if self.members().is_ok() {
            crate::log(
                "info",
                format_args!("{name}: the memberships were read again"),
            );
        }
        Ok(())
    }

    /// Whether the memberships that were read last are those that are there. Nobody has to wait
    /// while this looks. If they cannot be read, whoever asks for them tries again, and the log
    /// tells of it then, so this does not.
    fn has_all_members(&self) -> Result<bool, Failure> {
        if !lock(&self.members).is_read() {
            return Ok(true);
        }
        let there = self.store.list_oids(Some("membership"));
        let mut there = there.map_err(Failure::of_memberships)?;
        there.sort();
        there.dedup();
        Ok(self.members().map_or(true, |m| m.oids == there))
    }

    fn look_after(&self, name: &str, after: Option<usize>) {
        let now = *self.changes().borrow();
        let (due, news) = {
            let mut upkeep = lock(&self.upkeep);
            let news = upkeep.seen != Some(now);
            upkeep.seen = Some(now);
            let due = news || upkeep.more;
            (upkeep.failed.map_or(due, |at| at.elapsed() >= AGAIN), news)
        };
        if let Some(after) = after.filter(|_| due) {
            match self.loose() {
                Ok(count) if count < after => lock(&self.upkeep).more = false,
                Ok(_) => _ = self.pack(name),
                Err(e) => crate::log("error", format_args!("{name}: {e}")),
            }
        }
        if let Err(e) = news.then(|| self.look_for_unconfirmed(name)).transpose() {
            crate::log("error", format_args!("{name}: {e}"));
        }
    }

    /// Put the loose objects in packs, one after the other. Others may write meanwhile: a write
    /// that has to choose between copies waits for the pack that is being made, and is asked to try
    /// again after ten seconds. Returns how many objects were packed.
    pub fn pack(&self, name: &str) -> Result<usize, Failure> {
        let (mut count, mut more) = (0, true);
        let mut result = Ok(());
        for n in 0..PACKS_AT_ONCE {
            if n > 0 {
                // Nothing is held now, so those who waited get their turn.
                thread::sleep(PACK_PAUSE);
            }
            if self.ending.load(Ordering::Relaxed) {
                break;
            }
            match self.pack_some() {
                Ok(done) => (count, more) = (count + done.packed, done.more),
                Err(e) => result = Err(e),
            }
            if !more || result.is_err() {
                break;
            }
        }
        if count > 0 || result.is_ok() {
            crate::log("info", format_args!("{name}: {count} objects packed"));
        }
        if let Err(e) = &result {
            crate::log(
                "error",
                format_args!("{name}: packing failed, and is tried again later: {e}"),
            );
        }
        let mut upkeep = lock(&self.upkeep);
        upkeep.more = more;
        upkeep.failed = result.is_err().then(Instant::now);
        result.map(|()| count)
    }

    /// Make one pack.
    fn pack_some(&self) -> Result<Packed, Failure> {
        // Not while temporary files are removed: some may be of this pack.
        let _alone = lock(&self.packing);
        let note = self.packing_note();
        // The number of a pack that is gone would be given to another one.
        self.see_to_packs()?;
        fs::write(&note, "").map_err(|source| StoreError::Io {
            path: note.clone(),
            source,
        })?;
        let packed = self.store.pack_up_to(PACK);
        _ = fs::remove_file(&note);
        self.see_to_packs()?;
        Ok(packed?)
    }

    /// Remember the packs that are there. Fails if one is gone, or a file of it, until it is back.
    pub(crate) fn see_to_packs(&self) -> Result<(), Failure> {
        let dir = self.store.root().join("packs");
        let failure = |kind, path, source| Failure {
            kind,
            error: StoreError::Io { path, source },
        };
        let io = |source| failure(Kind::Check, dir.clone(), source);
        // Before looking, so that nobody remembers a pack meanwhile that is newer than the look.
        let mut upkeep = lock(&self.upkeep);
        let mut there = BTreeSet::new();
        match fs::read_dir(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
            Ok(files) => {
                for file in files {
                    there.extend(file.map_err(io)?.file_name().into_string().ok());
                }
            }
        }
        if let Some(gone) = upkeep.packs.difference(&there).next() {
            let why = io::Error::other("it was there before, and is not any more");
            return Err(failure(Kind::Pack, dir.join(gone), why));
        }
        // Without an index, a pack counts for nothing yet, and is moved away if it never gets one.
        let packs = there.iter().filter_map(|f| f.strip_suffix(".idx"));
        let files = packs.flat_map(|p| [format!("{p}.idx"), format!("{p}.pack")]);
        let files: Vec<_> = files.filter(|f| there.contains(f)).collect();
        upkeep.packs.extend(files);
        Ok(())
    }

    /// Tell of a pack that was cut off when the server was killed. What it left was put right
    /// when the repository was opened.
    pub(crate) fn tell_of_cut_off_pack(&self) -> io::Result<()> {
        match fs::remove_file(self.packing_note()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(()) => {
                crate::log(
                    "warning",
                    format_args!(
                        "{}: the server was killed while packing. Everything was checked",
                        self.name()
                    ),
                );
                Ok(())
            }
        }
    }

    fn packing_note(&self) -> PathBuf {
        self.store.root().with_file_name(PACKING)
    }

    /// How many loose objects there are that go into packs.
    fn loose(&self) -> Result<usize, StoreError> {
        let dir = self.store.root().join("objects");
        let count = || -> io::Result<usize> {
            let mut count = 0;
            for shard in fs::read_dir(&dir)? {
                let shard = shard?;
                if !shard.file_type()?.is_dir() {
                    continue;
                }
                for file in fs::read_dir(shard.path())? {
                    let name = file?.file_name();
                    let name = name.to_string_lossy();
                    if name.ends_with(".json") && !name.starts_with("blob_") {
                        count += 1;
                    }
                }
            }
            Ok(count)
        };
        count().map_err(|source| StoreError::Io {
            path: dir.clone(),
            source,
        })
    }

    /// After a revocation, find the objects that rested on the key. Also after a copy may have
    /// been replaced, for as long as there are any.
    fn look_for_unconfirmed(&self, name: &str) -> Result<(), Failure> {
        let members = self.members()?;
        let (before, old) = {
            let upkeep = lock(&self.upkeep);
            (upkeep.revoked.clone(), upkeep.unconfirmed.clone())
        };
        let candidates = match (members.revoked == before, old.is_empty()) {
            (true, true) => return Ok(()),
            (true, false) => old.to_vec(),
            (false, _) => self.store.list_oids(None)?,
        };
        let mut found = Vec::new();
        for oid in candidates {
            if !self.is_confirmed(&members, &oid)? {
                found.push(oid);
            }
        }
        found.sort();
        if *old != found && !found.is_empty() {
            let n = found.len();
            crate::log(
                "warning",
                format_args!(
                    "{name}: {n} objects are signed only with keys that are revoked, see /unconfirmed"
                ),
            );
        }
        let mut upkeep = lock(&self.upkeep);
        upkeep.revoked.clone_from(&members.revoked);
        upkeep.unconfirmed = Arc::new(found);
        Ok(())
    }

    fn is_confirmed(&self, members: &Members, oid: &str) -> Result<bool, StoreError> {
        let Some((kind, _)) = oid.rsplit_once('_') else {
            return Ok(true);
        };
        if !SIGNED.contains(&kind) {
            return Ok(true);
        }
        match self.store.get(oid) {
            // Without a signature it never rested on a key.
            Ok(object) => Ok(object.get("sig").is_none() || confirmed(members, kind, &object)),
            Err(StoreError::NotFound(_)) => Ok(true),
            Err(StoreError::Corrupt { .. }) => Ok(self.store.unread(oid)?.is_some()),
            Err(e) => Err(e),
        }
    }
}

/// Start looking after the repositories, now and then [`EVERY`] so often, until the server ends.
pub async fn run(repos: Arc<Repos>, after: Option<usize>) {
    // Apart from each other, as comparing copies can take long.
    let (compared, counted, members) = (repos.clone(), repos.clone(), repos.clone());
    tokio::join!(
        repeat(move || members.look_at_members()),
        repeat(move || repos.look_after(after)),
        repeat(move || compared.compare_copies()),
        repeat(move || counted.count_usage()),
    );
}

async fn repeat(work: impl Fn() + Clone + Send + 'static) {
    let mut every = tokio::time::interval(EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let work = work.clone();
        // Waited for at the end, so that a pack is not cut off.
        if let Err(e) = tokio::task::spawn_blocking(work).await {
            crate::log("error", format_args!("upkeep failed: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use avcs_store::ObjectStore;
    use tempfile::TempDir;

    use super::*;
    use crate::members::Decided;

    #[test]
    fn a_pack_that_is_remembered_during_a_look_is_there() {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::new(dir.path());
        store.init().unwrap();
        let repo = Repo::new(store, Vec::new(), Decided::default()).unwrap();
        let packs = repo.store.root().join("packs");
        fs::create_dir_all(&packs).unwrap();
        thread::scope(|s| {
            let mut upkeep = lock(&repo.upkeep);
            let look = s.spawn(|| repo.see_to_packs());
            // Long enough to get to where it waits.
            thread::sleep(Duration::from_millis(300));
            for file in ["pack-0.pack", "pack-0.idx"] {
                fs::write(packs.join(file), "").unwrap();
                upkeep.packs.insert(file.into());
            }
            drop(upkeep);
            look.join().unwrap().unwrap();
        });
        fs::remove_file(packs.join("pack-0.idx")).unwrap();
        repo.see_to_packs().unwrap_err();
    }

    #[test]
    fn members_are_not_read_again_while_they_stay_the_same() {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::new(dir.path());
        store.init().unwrap();
        let m = r#"{"type":"membership","actorId":"human:a","role":"reader"}"#;
        store.put(&avcs_core::Value::from_json(m).unwrap()).unwrap();
        let repo = Repo::new(store, Vec::new(), Decided::default()).unwrap();
        let (first, writes) = (repo.members().unwrap(), *repo.changes().borrow());
        for _ in 0..3 {
            repo.look_at_members("r").unwrap();
        }
        assert!(Arc::ptr_eq(&first, &repo.members().unwrap()));
        assert_eq!(*repo.changes().borrow(), writes);
    }

    #[test]
    fn what_a_look_leaves_is_packed_at_the_next_one() {
        let dir = TempDir::new().unwrap();
        let store = ObjectStore::new(dir.path());
        store.init().unwrap();
        let intent = r#"{"type":"intent","title":"t","createdAt":"t"}"#;
        store
            .put(&avcs_core::Value::from_json(intent).unwrap())
            .unwrap();
        let repo = Repo::new(store, Vec::new(), Decided::default()).unwrap();
        repo.ending.store(true, Ordering::Relaxed);
        repo.look_after("r", Some(1));
        assert_eq!(repo.loose().unwrap(), 1);
        repo.ending.store(false, Ordering::Relaxed);
        // Nothing was written since.
        repo.look_after("r", Some(1));
        assert_eq!(repo.loose().unwrap(), 0);
        assert!(!lock(&repo.upkeep).more);
    }
}
