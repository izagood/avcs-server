//! What the log says of errors that come up again and again.

use std::collections::HashMap;
use std::fmt;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

use avcs_store::StoreError;

use crate::limits::{CHECKS_TOLD, ERROR_AGAIN, ERROR_CHARS, ERROR_REPOS, ERRORS_TOLD};
use crate::repo::lock;

/// Where the errors of further repositories go when there are too many. No repository has this name.
const OTHERS: &str = "other repositories";

/// What an error is about. In the log, no kind takes the room of another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A membership, such as a revocation, that is not there any more or cannot be made out.
    Membership,
    /// A pack that is not there any more.
    Pack,
    /// Whether all of these are there could not be found out.
    Check,
    /// Anything else.
    Other,
}

impl Kind {
    /// How many errors of this kind are told apart.
    fn room(self) -> usize {
        match self {
            Self::Other => ERRORS_TOLD,
            Self::Membership | Self::Pack | Self::Check => CHECKS_TOLD,
        }
    }
}

/// An error of the store, and what it is about. There is no way back to a [`StoreError`] by `?`, so
/// that the kind is not lost on the way to the log.
#[derive(Debug)]
pub struct Failure {
    /// What it is about.
    pub kind: Kind,
    /// What went wrong.
    pub error: StoreError,
}

impl Failure {
    /// The memberships could not be read, or not all of them.
    pub(crate) fn of_memberships(error: StoreError) -> Self {
        let kind = match &error {
            StoreError::Io { path, source }
                if source.kind() == ErrorKind::NotFound && is_pack(path) =>
            {
                Kind::Pack
            }
            // This may be another file each time, and says nothing about what is stored. One that
            // is not there may just have been moved or tidied up.
            StoreError::Io { .. } => Kind::Check,
            _ => Kind::Membership,
        };
        Self { kind, error }
    }
}

/// Whether `path` is where a pack should be: its index is there. One that is being made, and may be
/// given up, has none yet.
fn is_pack(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "pack") && path.with_extension("idx").exists()
}

impl From<StoreError> for Failure {
    fn from(error: StoreError) -> Self {
        let kind = Kind::Other;
        Self { kind, error }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

/// An error that is in the log.
#[derive(Debug)]
struct Said {
    kind: Kind,
    text: String,
    /// Whether it stands for all errors of its kind that there was no more room for.
    is_rest: bool,
    at: Instant,
    /// How often it came up since.
    more: u64,
}

/// The errors that the log told of lately, by repository. Each is told at once, and then for as long
/// as it goes on once in [`ERROR_AGAIN`], with how often it came up.
#[derive(Debug, Default)]
pub(crate) struct Errors {
    said: Mutex<HashMap<String, Vec<Said>>>,
}

impl Errors {
    /// An error came up in `repo`.
    pub fn tell(&self, repo: &str, kind: Kind, error: &str) {
        for line in self.lines(repo, kind, error, Instant::now()) {
            crate::log("error", format_args!("{line}"));
        }
    }

    /// What to write to the log when an error comes up. This may be about earlier ones, too, as
    /// nobody else looks whether it is time to tell how often they came up.
    fn lines(&self, repo: &str, kind: Kind, error: &str, now: Instant) -> Vec<String> {
        let mut said = lock(&self.said);
        let has_room = said.contains_key(repo) || said.len() < ERROR_REPOS;
        let (repo, error) = match has_room {
            true => (repo, error.to_owned()),
            false => (OTHERS, format!("{repo}: {error}")),
        };
        let error: String = error.chars().take(ERROR_CHARS).collect();
        let is_over = |s: &Said| now.saturating_duration_since(s.at) >= ERROR_AGAIN;
        // One that did not come up again in its time is as good as forgotten.
        let same = |s: &&mut Said| {
            !s.is_rest && s.kind == kind && s.text == error && (s.more > 0 || !is_over(s))
        };
        let known = said.get_mut(repo).and_then(|l| l.iter_mut().find(same));
        let is_known = known.map(|s| s.more += 1).is_some();

        let mut lines = Vec::new();
        said.retain(|repo, list| {
            list.retain_mut(|s| {
                if !is_over(s) {
                    return true;
                }
                if s.more == 0 {
                    return false;
                }
                let (text, more) = (&s.text, s.more);
                lines.push(format!("{repo}: {text} ({more} more since the last line)"));
                (s.at, s.more) = (now, 0);
                true
            });
            !list.is_empty()
        });
        if is_known {
            return lines;
        }

        let list = said.entry(repo.to_owned()).or_default();
        let mut alike: Vec<_> = list.iter_mut().filter(|s| s.kind == kind).collect();
        let is_rest = alike.iter().filter(|s| !s.is_rest).count() >= kind.room();
        if is_rest && let Some(rest) = alike.iter_mut().find(|s| s.is_rest) {
            rest.more += 1;
            return lines;
        }
        let text = match is_rest {
            true => format!("other errors, such as {error}"),
            false => error,
        };
        lines.push(format!("{repo}: {text}"));
        list.push(Said {
            kind,
            text,
            is_rest,
            at: now,
            more: 0,
        });
        lines
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn an_error_is_told_at_once_and_then_with_how_often_it_came_up() {
        let (errors, start) = (Errors::default(), Instant::now());
        assert_eq!(errors.lines("a/b", Kind::Other, "x", start), ["a/b: x"]);
        for _ in 0..999 {
            assert!(
                errors
                    .lines("a/b", Kind::Other, "x", start + SECOND)
                    .is_empty()
            );
        }
        let last = start + ERROR_AGAIN - SECOND;
        assert!(errors.lines("a/b", Kind::Other, "x", last).is_empty());
        let again = start + ERROR_AGAIN;
        let says = ["a/b: x (1001 more since the last line)"];
        assert_eq!(errors.lines("a/b", Kind::Other, "x", again), says);
        // The minute begins anew, and so does the count.
        assert!(
            errors
                .lines("a/b", Kind::Other, "x", again + SECOND)
                .is_empty()
        );
        let says = ["a/b: x (2 more since the last line)"];
        assert_eq!(
            errors.lines("a/b", Kind::Other, "x", again + ERROR_AGAIN),
            says
        );
        // After a quiet time it is as new.
        let later = again + ERROR_AGAIN * 3;
        assert_eq!(errors.lines("a/b", Kind::Other, "x", later), ["a/b: x"]);
    }

    #[test]
    fn one_error_does_not_hide_another() {
        let (errors, start) = (Errors::default(), Instant::now());
        for (repo, error) in [("a/b", "x"), ("a/b", "y"), ("a/c", "x")] {
            let says = [format!("{repo}: {error}")];
            assert_eq!(errors.lines(repo, Kind::Other, error, start), says);
            assert!(errors.lines(repo, Kind::Other, error, start).is_empty());
        }
        // How often one came up is told also when it is another one that comes up later.
        let mut lines = errors.lines("a/d", Kind::Other, "z", start + ERROR_AGAIN);
        lines.sort();
        let more = "(1 more since the last line)";
        let says = [
            format!("a/b: x {more}"),
            format!("a/b: y {more}"),
            format!("a/c: x {more}"),
            "a/d: z".to_owned(),
        ];
        assert_eq!(lines, says);
        // What did not come up again is forgotten.
        errors.lines("a/d", Kind::Other, "z", start + ERROR_AGAIN * 2);
        assert_eq!(lock(&errors.said).len(), 1);
    }

    #[test]
    fn only_so_many_errors_are_told_and_remembered() {
        let (errors, start) = (Errors::default(), Instant::now());
        let long = "é".repeat(ERROR_CHARS * 2);
        let mut lines = Vec::new();
        for n in 0..1000 {
            lines.extend(errors.lines("a/b", Kind::Other, &format!("{n} {long}"), start));
        }
        assert_eq!(lines.len(), ERRORS_TOLD + 1);
        assert!(
            lines[ERRORS_TOLD].starts_with(&format!("a/b: other errors, such as {ERRORS_TOLD} "))
        );
        assert!(lines.iter().all(|l| l.chars().count() < ERROR_CHARS + 50));
        // Another repository has its own room.
        assert_eq!(errors.lines("a/c", Kind::Other, "x", start), ["a/c: x"]);
        let lines = errors.lines("a/b", Kind::Other, "0", start + ERROR_AGAIN);
        let rest = 1000 - ERRORS_TOLD - 1;
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with(&format!(" ({rest} more since the last line)")));
        assert_eq!(lines[1], "a/b: 0");
    }

    #[test]
    fn only_so_many_repositories_are_remembered() {
        let (errors, start) = (Errors::default(), Instant::now());
        for n in 0..ERROR_REPOS + 1000 {
            errors.lines(&format!("a/{n}"), Kind::Other, "x", start);
        }
        let said = lock(&errors.said);
        assert_eq!(said.len(), ERROR_REPOS + 1);
        assert_eq!(said[OTHERS].len(), ERRORS_TOLD + 1);
        assert_eq!(said[OTHERS][0].text, format!("a/{ERROR_REPOS}: x"));
        drop(said);
        // Those that have room keep it.
        assert_eq!(errors.lines("a/0", Kind::Other, "y", start), ["a/0: y"]);
    }

    #[test]
    fn each_kind_of_error_has_room_of_its_own() {
        let kinds = [Kind::Membership, Kind::Pack, Kind::Check, Kind::Other];
        for full in kinds {
            let (errors, start) = (Errors::default(), Instant::now());
            // The same ones go on all the time, more than there is room for.
            let go_on = |now| -> Vec<_> {
                let each = (0..ERRORS_TOLD + 5).map(|n| format!("e{n}"));
                each.flat_map(|e| errors.lines("a/b", full, &e, now))
                    .collect()
            };
            let lines = go_on(start);
            assert_eq!(lines.len(), full.room() + 1, "{full:?}");
            let rest = format!("a/b: other errors, such as e{}", full.room());
            assert_eq!(lines[full.room()], rest);
            for n in 1..12 {
                go_on(start + SECOND * 25 * n);
            }
            let now = start + SECOND * 300;
            for kind in kinds.into_iter().filter(|k| *k != full) {
                let error = format!("{kind:?}");
                let says = format!("a/b: {error}");
                assert!(errors.lines("a/b", kind, &error, now).contains(&says));
                assert!(errors.lines("a/b", kind, &error, now).is_empty());
            }
            // Those are told again after a minute, too.
            let lines = go_on(now + ERROR_AGAIN);
            for kind in kinds.into_iter().filter(|k| *k != full) {
                let says = format!("a/b: {kind:?} (1 more since the last line)");
                assert_eq!(lines.iter().filter(|l| **l == says).count(), 1, "{full:?}");
            }
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_no_membership_that_is_gone() {
        let kind = |e| Failure::of_memberships(e).kind;
        let (path, source) = ("x".into(), std::io::Error::other("x"));
        assert_eq!(kind(StoreError::Io { path, source }), Kind::Check);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pack-1.idx"), "").unwrap();
        let of_file = |name: &str, why: ErrorKind| {
            let (path, source) = (dir.path().join(name), why.into());
            kind(StoreError::Io { path, source })
        };
        let gone = ErrorKind::NotFound;
        assert_eq!(of_file("pack-1.pack", gone), Kind::Pack);
        for name in ["pack-1.idx", "pack-1.json", "pack-2.pack", "objlog", ""] {
            assert_eq!(of_file(name, gone), Kind::Check, "{name}");
        }
        let denied = ErrorKind::PermissionDenied;
        assert_eq!(of_file("pack-1.pack", denied), Kind::Check);
        assert_eq!(kind(StoreError::NotFound("x".into())), Kind::Membership);
        let (oid, reason) = ("x".into(), "x".into());
        assert_eq!(kind(StoreError::Corrupt { oid, reason }), Kind::Membership);
    }
}
