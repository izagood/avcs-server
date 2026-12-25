//! What the log says of errors that come up again and again.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use crate::limits::{ERROR_AGAIN, ERROR_CHARS, ERROR_REPOS, ERRORS_TOLD};
use crate::repo::lock;

/// Where the errors of further repositories go when there are too many. No repository has this name.
const OTHERS: &str = "other repositories";

/// An error that is in the log.
#[derive(Debug)]
struct Said {
    text: String,
    /// Whether it stands for all errors that there was no more room for.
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
    pub fn tell(&self, repo: &str, error: &str) {
        for line in self.lines(repo, error, Instant::now()) {
            crate::log("error", format_args!("{line}"));
        }
    }

    /// What to write to the log when an error comes up. This may be about earlier ones, too, as
    /// nobody else looks whether it is time to tell how often they came up.
    fn lines(&self, repo: &str, error: &str, now: Instant) -> Vec<String> {
        let mut said = lock(&self.said);
        let has_room = said.contains_key(repo) || said.len() < ERROR_REPOS;
        let (repo, error) = match has_room {
            true => (repo, error.to_owned()),
            false => (OTHERS, format!("{repo}: {error}")),
        };
        let error: String = error.chars().take(ERROR_CHARS).collect();
        let is_over = |s: &Said| now.saturating_duration_since(s.at) >= ERROR_AGAIN;
        // One that did not come up again in its time is as good as forgotten.
        let same = |s: &&mut Said| !s.is_rest && s.text == error && (s.more > 0 || !is_over(s));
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
        let is_rest = list.iter().filter(|s| !s.is_rest).count() >= ERRORS_TOLD;
        if is_rest && let Some(rest) = list.iter_mut().find(|s| s.is_rest) {
            rest.more += 1;
            return lines;
        }
        let text = match is_rest {
            true => format!("other errors, such as {error}"),
            false => error,
        };
        lines.push(format!("{repo}: {text}"));
        list.push(Said {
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
        assert_eq!(errors.lines("a/b", "x", start), ["a/b: x"]);
        for _ in 0..999 {
            assert!(errors.lines("a/b", "x", start + SECOND).is_empty());
        }
        let last = start + ERROR_AGAIN - SECOND;
        assert!(errors.lines("a/b", "x", last).is_empty());
        let again = start + ERROR_AGAIN;
        let says = ["a/b: x (1001 more since the last line)"];
        assert_eq!(errors.lines("a/b", "x", again), says);
        // The minute begins anew, and so does the count.
        assert!(errors.lines("a/b", "x", again + SECOND).is_empty());
        let says = ["a/b: x (2 more since the last line)"];
        assert_eq!(errors.lines("a/b", "x", again + ERROR_AGAIN), says);
        // After a quiet time it is as new.
        let later = again + ERROR_AGAIN * 3;
        assert_eq!(errors.lines("a/b", "x", later), ["a/b: x"]);
    }

    #[test]
    fn one_error_does_not_hide_another() {
        let (errors, start) = (Errors::default(), Instant::now());
        for (repo, error) in [("a/b", "x"), ("a/b", "y"), ("a/c", "x")] {
            let says = [format!("{repo}: {error}")];
            assert_eq!(errors.lines(repo, error, start), says);
            assert!(errors.lines(repo, error, start).is_empty());
        }
        // How often one came up is told also when it is another one that comes up later.
        let mut lines = errors.lines("a/d", "z", start + ERROR_AGAIN);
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
        errors.lines("a/d", "z", start + ERROR_AGAIN * 2);
        assert_eq!(lock(&errors.said).len(), 1);
    }

    #[test]
    fn only_so_many_errors_are_told_and_remembered() {
        let (errors, start) = (Errors::default(), Instant::now());
        let long = "é".repeat(ERROR_CHARS * 2);
        let mut lines = Vec::new();
        for n in 0..1000 {
            lines.extend(errors.lines("a/b", &format!("{n} {long}"), start));
        }
        assert_eq!(lines.len(), ERRORS_TOLD + 1);
        assert!(
            lines[ERRORS_TOLD].starts_with(&format!("a/b: other errors, such as {ERRORS_TOLD} "))
        );
        assert!(lines.iter().all(|l| l.chars().count() < ERROR_CHARS + 50));
        // Another repository has its own room.
        assert_eq!(errors.lines("a/c", "x", start), ["a/c: x"]);
        let lines = errors.lines("a/b", "0", start + ERROR_AGAIN);
        let rest = 1000 - ERRORS_TOLD - 1;
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with(&format!(" ({rest} more since the last line)")));
        assert_eq!(lines[1], "a/b: 0");
    }

    #[test]
    fn only_so_many_repositories_are_remembered() {
        let (errors, start) = (Errors::default(), Instant::now());
        for n in 0..ERROR_REPOS + 1000 {
            errors.lines(&format!("a/{n}"), "x", start);
        }
        let said = lock(&errors.said);
        assert_eq!(said.len(), ERROR_REPOS + 1);
        assert_eq!(said[OTHERS].len(), ERRORS_TOLD + 1);
        assert_eq!(said[OTHERS][0].text, format!("a/{ERROR_REPOS}: x"));
        drop(said);
        // Those that have room keep it.
        assert_eq!(errors.lines("a/0", "y", start), ["a/0: y"]);
    }
}
