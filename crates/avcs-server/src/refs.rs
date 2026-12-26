//! For which names there is a ref. The store keeps each in a file with that name, and a file system
//! does not take every name. The refs `member:<actor>` are for other programs, and this server goes
//! by the memberships, so a member without one is a member like any other.

use std::fs;
use std::io::ErrorKind;

use avcs_store::{ObjectStore, StoreError};

/// The most bytes in the name of a file.
const FILE_NAME_BYTES: usize = 255;
/// What the store adds to that name while it writes: `.tmp.new-`, 16 hex digits, `-` and a number.
const WHILE_WRITING_BYTES: usize = 9 + 16 + 1 + 20;

/// The name of the file that the store has for a ref.
fn file_name(name: &str) -> String {
    name.replace('%', "%25")
        .replace('/', "%2F")
        .replace('\\', "%5C")
}

/// Whether this server points a ref with this name at anything. The store takes none that ends like
/// the name of a file that it is still writing.
pub(crate) fn is_kept(name: &str) -> bool {
    file_name(name).len() + WHILE_WRITING_BYTES <= FILE_NAME_BYTES
        && !name.contains('\0')
        && ![".tmp-", ".tmp.new-"].iter().any(|t| name.contains(t))
}

/// What a ref points at. There may be one that is not [kept](is_kept), from another program.
pub(crate) fn read(store: &ObjectStore, name: &str) -> Result<Option<String>, StoreError> {
    let can_be = file_name(name).len() <= FILE_NAME_BYTES && !name.contains('\0');
    if can_be {
        store.get_ref(name)
    } else {
        Ok(None)
    }
}

/// Point a ref at `oid`. One that is not [kept](is_kept) is removed if it points elsewhere.
pub(crate) fn point(store: &ObjectStore, name: &str, oid: &str) -> Result<(), StoreError> {
    let old = read(store, name)?;
    if old.as_deref() == Some(oid) {
        return Ok(());
    }
    if is_kept(name) {
        return store.set_ref(name, oid);
    }
    if old.is_some() {
        let path = store.root().join("refs").join(file_name(name));
        match fs::remove_file(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            done => done.map_err(|source| StoreError::Io { path, source })?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names whose files have as many bytes.
    fn names(bytes: usize) -> [String; 4] {
        let fill = |start: &str, unit: &str, each: usize| {
            let room = bytes - start.len();
            start.to_owned() + &unit.repeat(room / each) + &"x".repeat(room % each)
        };
        [
            fill("member:", "x", 1),
            fill("member:", "/", 3),
            fill("member:", "%", 3),
            fill("member:", "한", 3),
        ]
    }

    #[test]
    fn a_ref_is_kept_if_its_file_can_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path());
        store.init().unwrap();
        for name in names(209) {
            assert!(is_kept(&name), "{name}");
            for oid in ["one", "two"] {
                point(&store, &name, oid).unwrap();
                assert_eq!(read(&store, &name).unwrap().as_deref(), Some(oid));
            }
            // It is where this module looks for it.
            assert!(store.root().join("refs").join(file_name(&name)).exists());
        }
        let refs = store.list_refs().unwrap();
        assert_eq!(refs.len(), 4);
        let others = ["member:a\0b", "member:a.tmp-1-2", "member:a.tmp.new-0-1"];
        let others = others.map(str::to_owned);
        for name in [210, 255, 256, 1000].iter().flat_map(|n| names(*n)) {
            assert!(!is_kept(&name), "{name}");
            point(&store, &name, "one").unwrap();
            assert_eq!(read(&store, &name).unwrap(), None);
        }
        for name in others {
            assert!(!is_kept(&name), "{name}");
            point(&store, &name, "one").unwrap();
            assert_eq!(read(&store, &name).unwrap(), None);
        }
        assert_eq!(store.list_refs().unwrap(), refs);
    }

    #[test]
    fn the_store_adds_as_much_to_a_name_as_is_left_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path());
        store.init().unwrap();
        // All but the number, which has at least one digit.
        let most = FILE_NAME_BYTES - (WHILE_WRITING_BYTES - 20);
        let [name, ..] = names(most);
        let Err(StoreError::Io { source, .. }) = store.set_ref(&name, "one") else {
            panic!("it was written");
        };
        assert_eq!(source.kind(), ErrorKind::InvalidFilename);
    }

    #[test]
    fn a_ref_of_another_program_that_is_not_kept_stays_while_it_is_right() {
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path());
        store.init().unwrap();
        for name in names(255) {
            fs::write(store.root().join("refs").join(file_name(&name)), "one\n").unwrap();
            point(&store, &name, "one").unwrap();
            assert_eq!(read(&store, &name).unwrap().as_deref(), Some("one"));
            point(&store, &name, "two").unwrap();
            assert_eq!(read(&store, &name).unwrap(), None);
            point(&store, &name, "two").unwrap();
        }
        assert!(store.list_refs().unwrap().is_empty());
    }
}
