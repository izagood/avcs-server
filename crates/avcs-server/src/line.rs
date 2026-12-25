//! One turn at a time, for work that takes much memory. Whoever used the least of it lately is the
//! next, so that nobody can keep the others from it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::{Instant, timeout};

use crate::places::{Key, Share};
use crate::repo::lock;

/// After this time, what a repository used counts half.
const HALF_LIFE: Duration = Duration::from_secs(300);

/// Those who wait for the turn.
#[derive(Debug)]
pub struct Line {
    share: Share,
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    next: u64,
    turn: Option<Turn>,
    /// How many seconds each repository had the turn, as of a moment.
    used: HashMap<Key, (f64, Instant)>,
    /// The first to come first.
    waiting: Vec<Waiting>,
}

/// Whose turn it is, and since when.
#[derive(Debug)]
struct Turn {
    id: u64,
    repo: Key,
    since: Instant,
}

#[derive(Debug)]
struct Waiting {
    id: u64,
    address: Key,
    repo: Key,
    go: oneshot::Sender<()>,
}

/// The turn, or the wish for it. Dropping it lets the next one go.
#[derive(Debug)]
#[must_use = "the turn is over as soon as this is dropped"]
pub struct InLine {
    id: u64,
    state: Arc<Mutex<State>>,
}

impl Line {
    /// As many may wait as `share` says.
    pub fn new(share: Share) -> Self {
        Self {
            share,
            state: Arc::default(),
        }
    }

    /// Wait up to `wait` for the turn. `None` if that was not enough, or if too many wait. When
    /// there is no room, somebody gives way whose repository used more than this one.
    pub async fn take(&self, address: Key, repo: Key, wait: Duration) -> Option<InLine> {
        let (go, gone) = oneshot::channel();
        let place = {
            let mut state = lock(&self.state);
            let now = Instant::now();
            let of_address = state.waiting.iter().filter(|w| w.address == address);
            let of_repo = state.waiting.iter().filter(|w| w.repo == repo);
            if of_address.count() >= self.share.address || of_repo.count() >= self.share.repo {
                return None;
            }
            if state.waiting.len() >= self.share.total {
                let most = (0..state.waiting.len())
                    .max_by_key(|&i| (state.used(&state.waiting[i].repo, now), i))?;
                if state.used(&state.waiting[most].repo, now) <= state.used(&repo, now) {
                    return None;
                }
                state.waiting.remove(most);
            }
            let id = state.next;
            state.next += 1;
            state.waiting.push(Waiting {
                id,
                address,
                repo,
                go,
            });
            state.give(now);
            InLine {
                id,
                state: self.state.clone(),
            }
        };
        timeout(wait, gone).await.ok()?.ok()?;
        Some(place)
    }
}

/// What is left of `seconds` after `time`.
fn left(seconds: f64, time: Duration) -> f64 {
    seconds * (-time.as_secs_f64() / HALF_LIFE.as_secs_f64()).exp2()
}

impl State {
    /// The whole seconds that a repository had the turn lately. Those who used less than one are
    /// all the same.
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn used(&self, repo: &Key, now: Instant) -> u64 {
        let before = self.used.get(repo);
        let before = before.map_or(0.0, |(s, at)| left(*s, now - *at));
        let turn = self.turn.as_ref().filter(|turn| turn.repo == *repo);
        let current = turn.map_or(0.0, |turn| (now - turn.since).as_secs_f64());
        (before + current) as u64
    }

    /// Give the turn to the next one, if nobody has it.
    fn give(&mut self, now: Instant) {
        if self.turn.is_some() {
            return;
        }
        let next = (0..self.waiting.len()).min_by_key(|&i| self.used(&self.waiting[i].repo, now));
        if let Some(next) = next {
            let next = self.waiting.remove(next);
            self.turn = Some(Turn {
                id: next.id,
                repo: next.repo,
                since: now,
            });
            // Whoever is gone gives it back by dropping its `InLine`.
            _ = next.go.send(());
        }
    }

    fn end(&mut self, turn: Turn, now: Instant) {
        let before = self.used.get(&turn.repo);
        let before = before.map_or(0.0, |(s, at)| left(*s, now - *at));
        let seconds = before + (now - turn.since).as_secs_f64();
        self.used.insert(turn.repo, (seconds, now));
        // What makes no difference is forgotten.
        self.used.retain(|_, (s, at)| left(*s, now - *at) > 0.01);
        self.give(now);
    }
}

impl Drop for InLine {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        if let Some(turn) = state.turn.take_if(|turn| turn.id == self.id) {
            state.end(turn, Instant::now());
        } else {
            state.waiting.retain(|w| w.id != self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;

    const SHARE: Share = Share {
        total: 4,
        address: 3,
        repo: 3,
    };
    const LONG: Duration = Duration::from_secs(3600);

    fn from(n: u8) -> Key {
        Key::Address([10, 0, 0, n].into())
    }

    fn to(name: &str) -> Key {
        Key::Repo(name.into())
    }

    type Taking<'a> = Pin<Box<dyn Future<Output = Option<InLine>> + 'a>>;

    async fn now(taking: &mut Taking<'_>) -> Option<Option<InLine>> {
        timeout(Duration::from_millis(1), taking).await.ok()
    }

    /// Someone who waits now.
    async fn waits<'a>(line: &'a Line, address: u8, repo: &str) -> Taking<'a> {
        let mut taking: Taking = Box::pin(line.take(from(address), to(repo), LONG));
        assert!(now(&mut taking).await.is_none());
        taking
    }

    /// Have the turn for so long.
    async fn work(line: &Line, repo: &str, seconds: u64) {
        let turn = line.take(from(9), to(repo), LONG).await.unwrap();
        tokio::time::sleep(Duration::from_secs(seconds)).await;
        drop(turn);
    }

    fn is_empty(line: &Line) -> bool {
        let state = lock(&line.state);
        state.turn.is_none() && state.waiting.is_empty()
    }

    /// Let all of them have the turn, in this order.
    async fn go(order: &mut [&mut Taking<'_>]) {
        for i in 0..order.len() {
            let turn = now(order[i]).await.expect("it is its turn").unwrap();
            for other in &mut order[i + 1..] {
                assert!(now(other).await.is_none(), "one at a time");
            }
            drop(turn);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_used_the_least_is_next() {
        let line = Line::new(SHARE);
        work(&line, "a", 20).await;
        work(&line, "b", 10).await;
        let turn = line.take(from(1), to("a"), LONG).await.unwrap();
        let mut a = waits(&line, 1, "a").await;
        let mut b = waits(&line, 1, "b").await;
        let mut c = waits(&line, 1, "c").await;
        let mut d = waits(&line, 2, "d").await;
        drop(turn);
        // Two used nothing: the first of them to come goes first.
        go(&mut [&mut c, &mut d, &mut b, &mut a]).await;
        assert!(is_empty(&line));
        // Some time later it is all the same.
        tokio::time::sleep(HALF_LIFE * 5).await;
        let turn = line.take(from(1), to("c"), LONG).await.unwrap();
        let mut a = waits(&line, 1, "a").await;
        let mut d = waits(&line, 1, "d").await;
        drop(turn);
        go(&mut [&mut a, &mut d]).await;
        assert!(lock(&line.state).used.len() <= 2);
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_more_than_the_turn_that_is_going_on() {
        let line = Arc::new(Line::new(SHARE));
        for (address, repo) in [(1, "a"), (2, "b"), (3, "c")] {
            let line = line.clone();
            tokio::spawn(async move {
                loop {
                    let turn = line.take(from(address), to(repo), LONG).await;
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    drop(turn);
                }
            });
        }
        for i in 0..20 {
            tokio::time::sleep(Duration::from_secs(50 + i)).await;
            let begin = Instant::now();
            work(&line, "z", 0).await;
            assert!(begin.elapsed() < Duration::from_secs(21));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn however_many_come_at_once_only_one_has_the_turn() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let line = Arc::new(Line::new(crate::limits::FOLDS_WAITING));
        let (at_work, had) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let many = (0..32).map(|i| {
            let (line, at_work, had) = (line.clone(), at_work.clone(), had.clone());
            tokio::spawn(async move {
                let taking = line.take(from(i), to(&i.to_string()), LONG);
                if i % 4 == 3 {
                    // Some do not wait for it, or leave when they have it.
                    _ = timeout(Duration::from_millis(u64::from(i)), taking).await;
                    return;
                }
                let turn = taking.await.unwrap();
                // As a reduction does, which goes on whoever leaves.
                let work = tokio::task::spawn_blocking(move || {
                    let _turn = turn;
                    assert_eq!(at_work.fetch_add(1, SeqCst), 0, "one at a time");
                    std::thread::sleep(Duration::from_millis(5));
                    had.fetch_add(1, SeqCst);
                    at_work.fetch_sub(1, SeqCst);
                });
                work.await.unwrap();
            })
        });
        for one in many.collect::<Vec<_>>() {
            one.await.unwrap();
        }
        assert_eq!(had.load(SeqCst), 24);
        assert!(is_empty(&line));
    }

    #[tokio::test(start_paused = true)]
    async fn who_used_much_gives_way_when_there_is_no_room() {
        let line = Line::new(SHARE);
        work(&line, "a", 20).await;
        work(&line, "b", 10).await;
        let turn = line.take(from(1), to("x"), LONG).await.unwrap();
        let mut first = waits(&line, 1, "a").await;
        let mut last = waits(&line, 1, "a").await;
        let mut b = waits(&line, 2, "b").await;
        let mut b2 = waits(&line, 2, "b").await;
        // Nobody gives way to one who used as much.
        assert!(line.take(from(3), to("a"), LONG).await.is_none());
        let mut c = waits(&line, 3, "c").await;
        assert!(now(&mut last).await.expect("it gave way").is_none());
        let mut d = waits(&line, 3, "d").await;
        assert!(now(&mut first).await.expect("it gave way").is_none());
        drop(turn);
        go(&mut [&mut c, &mut d, &mut b, &mut b2]).await;
        assert!(is_empty(&line));
    }

    #[tokio::test(start_paused = true)]
    async fn so_many_wait_for_so_long() {
        let line = Line::new(SHARE);
        let wait = Duration::from_secs(5);
        let turn = line.take(from(1), to("a"), wait).await.unwrap();
        let begin = Instant::now();
        assert!(line.take(from(1), to("a"), wait).await.is_none());
        assert_eq!(begin.elapsed(), wait);
        let of_address = [
            waits(&line, 1, "a").await,
            waits(&line, 1, "b").await,
            waits(&line, 1, "c").await,
        ];
        assert!(line.take(from(1), to("d"), LONG).await.is_none());
        drop(of_address);
        let of_repo = [
            waits(&line, 1, "a").await,
            waits(&line, 2, "a").await,
            waits(&line, 3, "a").await,
        ];
        assert!(line.take(from(4), to("a"), LONG).await.is_none());
        drop(of_repo);
        assert_eq!(begin.elapsed().as_secs(), 5, "they did not wait");
        // Nobody is told to go who is not there any more.
        assert!(lock(&line.state).waiting.is_empty());
        drop(turn);
        assert!(is_empty(&line));
    }
}
