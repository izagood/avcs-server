//! Places for what takes memory or time: so many in all, and so many for each address and each
//! repository, so that one of them cannot take what the others need.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::timeout;

use crate::repo::lock;

/// Whoever shares places.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Key {
    /// Clients with one address.
    Address(IpAddr),
    /// Requests to one repository.
    Repo(String),
}

/// How many places there are.
#[derive(Debug, Clone, Copy)]
pub struct Share {
    /// In all.
    pub total: usize,
    /// For one address.
    pub address: usize,
    /// For one repository.
    pub repo: usize,
}

/// Places that are given out until there are none.
#[derive(Debug)]
pub struct Places {
    share: Share,
    total: Arc<Semaphore>,
    /// Only of those who have or want a place.
    keys: Arc<Mutex<HashMap<Key, Arc<Semaphore>>>>,
}

/// One or more places. Dropping it gives them back.
#[derive(Debug)]
#[must_use = "the place is given back as soon as this is dropped"]
pub struct Place {
    // In this order: the permits have to be back when the keys are looked at.
    _total: OwnedSemaphorePermit,
    _own: Vec<Wanted>,
}

/// A share of a key, forgotten when nobody uses it any more.
#[derive(Debug)]
struct Wanted {
    permit: Option<OwnedSemaphorePermit>,
    share: Option<Arc<Semaphore>>,
    key: Key,
    keys: Arc<Mutex<HashMap<Key, Arc<Semaphore>>>>,
}

impl Drop for Wanted {
    fn drop(&mut self) {
        let mut keys = lock(&self.keys);
        self.permit = None;
        self.share = None;
        if keys
            .get(&self.key)
            .is_some_and(|s| Arc::strong_count(s) == 1)
        {
            keys.remove(&self.key);
        }
    }
}

impl Places {
    /// As many as `share` says.
    pub fn new(share: Share) -> Self {
        Self {
            share,
            total: Arc::new(Semaphore::new(share.total)),
            keys: Arc::default(),
        }
    }

    fn wanted(&self, key: &Key) -> (Wanted, usize) {
        let most = match key {
            Key::Address(_) => self.share.address,
            Key::Repo(_) => self.share.repo,
        };
        let mut keys = lock(&self.keys);
        let share = keys
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(most)));
        let wanted = Wanted {
            permit: None,
            share: Some(share.clone()),
            key: key.clone(),
            keys: self.keys.clone(),
        };
        (wanted, most)
    }

    /// Take `n` places for all of `keys`, or as many as one may have at most, and wait for them
    /// up to `wait`. The own share comes first, so that whoever has used it up waits without
    /// standing in the way of the others.
    pub async fn take(&self, keys: &[Key], n: usize, wait: Duration) -> Option<Place> {
        let take = async {
            let mut own = Vec::with_capacity(keys.len());
            for key in keys {
                let (mut wanted, most) = self.wanted(key);
                let share = wanted.share.clone()?;
                wanted.permit = Some(share.acquire_many_owned(count(n, most)).await.ok()?);
                own.push(wanted);
            }
            let n = count(n, self.share.total);
            let total = self.total.clone().acquire_many_owned(n).await.ok()?;
            Some(Place {
                _total: total,
                _own: own,
            })
        };
        timeout(wait, take).await.ok().flatten()
    }
}

/// Turns that take their share of all, of an address and of a repository at the same moment.
/// Whoever waits for one of them has none of the others, so it is in nobody's way. The first to
/// come is the first to go among those who can.
#[derive(Debug)]
pub struct Turns {
    share: Share,
    queue: Arc<Mutex<Queue>>,
}

/// How often others may go first in a repository while someone waits for a share of its address.
/// After that one share of the address is kept for them, so that everybody has a turn at some
/// time. The repository goes on: only what the same address sent later has to wait.
const PASSES: usize = 8;

#[derive(Debug, Default)]
struct Queue {
    next: u64,
    total: usize,
    taken: HashMap<Key, usize>,
    waiting: VecDeque<Waiting>,
}

#[derive(Debug)]
struct Waiting {
    id: u64,
    address: Key,
    repo: Key,
    passed: usize,
    go: oneshot::Sender<()>,
}

/// A turn, or the wish for one. Dropping it gives it back.
#[derive(Debug)]
#[must_use = "the turn is over as soon as this is dropped"]
pub struct Turn {
    id: u64,
    address: Key,
    repo: Key,
    share: Share,
    queue: Arc<Mutex<Queue>>,
}

impl Turns {
    /// As many at once as `share` says.
    pub fn new(share: Share) -> Self {
        Self {
            share,
            queue: Arc::default(),
        }
    }

    /// Wait for a turn, however long it takes.
    pub async fn take(&self, address: Key, repo: Key) -> Option<Turn> {
        let (go, gone) = oneshot::channel();
        let turn = {
            let mut queue = lock(&self.queue);
            let id = queue.next;
            queue.next += 1;
            queue.waiting.push_back(Waiting {
                id,
                address: address.clone(),
                repo: repo.clone(),
                passed: 0,
                go,
            });
            queue.give(self.share);
            Turn {
                id,
                address,
                repo,
                share: self.share,
                queue: self.queue.clone(),
            }
        };
        gone.await.ok()?;
        Some(turn)
    }
}

impl Queue {
    /// Give turns to all who can have one now.
    fn give(&mut self, share: Share) {
        // Addresses of which one share is for somebody further ahead.
        let mut kept: HashSet<Key> = HashSet::new();
        let mut i = 0;
        while self.total < share.total && i < self.waiting.len() {
            let w = &self.waiting[i];
            let free = |key, most| self.taken.get(key).is_none_or(|n| *n < most);
            let address = share.address - usize::from(kept.contains(&w.address));
            if !free(&w.repo, share.repo) || !free(&w.address, address) {
                if w.passed >= PASSES {
                    kept.insert(w.address.clone());
                }
                i += 1;
                continue;
            }
            let Some(w) = self.waiting.remove(i) else {
                break;
            };
            for earlier in self.waiting.iter_mut().take(i) {
                earlier.passed += usize::from(earlier.repo == w.repo);
            }
            self.total += 1;
            for key in [w.address, w.repo] {
                *self.taken.entry(key).or_default() += 1;
            }
            // Whoever is gone gives it back by dropping its `Turn`.
            _ = w.go.send(());
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut queue = lock(&self.queue);
        if let Some(i) = queue.waiting.iter().position(|w| w.id == self.id) {
            queue.waiting.remove(i);
        } else {
            queue.total -= 1;
            for key in [&self.address, &self.repo] {
                if let Some(n) = queue.taken.get_mut(key) {
                    *n -= 1;
                    if *n == 0 {
                        queue.taken.remove(key);
                    }
                }
            }
        }
        // Also when a wish is gone: a share may have been kept for it.
        queue.give(self.share);
    }
}

fn count(n: usize, most: usize) -> u32 {
    u32::try_from(n.min(most)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_address_or_repository_leaves_places_for_the_others() {
        let places = Places::new(Share {
            total: 4,
            address: 2,
            repo: 3,
        });
        let from = |n: u8| Key::Address(IpAddr::from([10, 0, 0, n]));
        let to = |name: &str| Key::Repo(name.into());
        let now = Duration::from_millis(5);
        let take = |a, r| {
            let keys = [from(a), to(r)];
            let places = &places;
            async move { places.take(&keys, 1, now).await }
        };
        let one = take(1, "a").await.unwrap();
        let _two = take(1, "a").await.unwrap();
        assert!(take(1, "b").await.is_none(), "the address has its share");
        let _three = take(2, "a").await.unwrap();
        assert!(take(2, "a").await.is_none(), "the repository has its share");
        let four = take(2, "b").await.unwrap();
        assert!(take(3, "b").await.is_none(), "there are no more");
        drop(one);
        let _five = take(1, "b").await.unwrap();
        drop(four);
        // More than there are of means all of them.
        let all = places.take(&[from(9)], 100, now).await;
        assert!(all.is_none());
        assert_eq!(lock(&places.keys).len(), 4);
        drop((_two, _three, _five));
        assert!(places.take(&[from(9)], 100, now).await.is_some());
        assert!(lock(&places.keys).is_empty());
    }

    const ONE_EACH: Share = Share {
        total: 4,
        address: 2,
        repo: 1,
    };

    fn from(n: u8) -> Key {
        Key::Address(IpAddr::from([10, 0, 0, n]))
    }

    fn to(name: &str) -> Key {
        Key::Repo(name.into())
    }

    async fn soon(turn: impl Future<Output = Option<Turn>>) -> Option<Turn> {
        timeout(Duration::from_millis(5), turn).await.ok().flatten()
    }

    #[tokio::test]
    async fn whoever_waits_for_a_turn_is_in_nobodys_way() {
        let turns = Turns::new(ONE_EACH);
        let take = |a, r| turns.take(from(a), to(r));
        let a = soon(take(1, "a")).await.unwrap();
        let b = soon(take(1, "b")).await.unwrap();
        let mut waiting = Vec::new();
        for repo in ["a", "b", "a", "b", "c"] {
            let mut turn = Box::pin(take(if repo == "c" { 1 } else { 2 }, repo));
            assert!(timeout(Duration::ZERO, &mut turn).await.is_err());
            waiting.push(turn);
        }
        // Neither for the same address, nor in the repository that waits for another address.
        drop(soon(take(2, "d")).await.unwrap());
        drop(soon(take(2, "c")).await.unwrap());
        let _c = soon(take(3, "c")).await.unwrap();
        let _d = soon(take(3, "d")).await.unwrap();
        assert!(soon(take(4, "e")).await.is_none(), "there are no more");
        drop((a, b));
        let first = waiting.remove(0).await.unwrap();
        let second = waiting.remove(0).await.unwrap();
        assert!(soon(waiting.remove(0)).await.is_none(), "one in each");
        drop((first, second, waiting, _c, _d));
        let queue = lock(&turns.queue);
        assert!(queue.total == 0 && queue.taken.is_empty() && queue.waiting.is_empty());
    }

    #[tokio::test]
    async fn everybody_has_a_turn_at_some_time() {
        let turns = Turns::new(ONE_EACH);
        let take = |a, r| turns.take(from(a), to(r));
        let x = soon(take(1, "x")).await.unwrap();
        let _y = soon(take(1, "y")).await.unwrap();
        let mut waiting = Box::pin(take(1, "a"));
        assert!(timeout(Duration::ZERO, &mut waiting).await.is_err());
        for _ in 0..PASSES {
            drop(soon(take(2, "a")).await.unwrap());
        }
        // The others go on in the repository, and the next share of the address is for it, even
        // when the repository is not free at that moment.
        let a = soon(take(2, "a")).await.unwrap();
        let mut later = Box::pin(take(1, "z"));
        assert!(timeout(Duration::ZERO, &mut later).await.is_err());
        drop(x);
        assert!(soon(&mut later).await.is_none());
        drop(soon(take(3, "z")).await.unwrap());
        drop(a);
        let waited = soon(waiting).await.unwrap();
        assert!(soon(&mut later).await.is_none(), "both shares are used");
        drop(waited);
        drop(soon(later).await.unwrap());
    }

    #[tokio::test]
    async fn an_address_keeps_one_share_and_not_more() {
        let turns = Turns::new(ONE_EACH);
        let take = |a, r| turns.take(from(a), to(r));
        let x = soon(take(1, "x")).await.unwrap();
        let y = soon(take(1, "y")).await.unwrap();
        let mut waiting = Vec::new();
        for repo in ["a", "b"] {
            let mut turn = Box::pin(take(1, repo));
            assert!(timeout(Duration::ZERO, &mut turn).await.is_err());
            waiting.push(turn);
            for _ in 0..PASSES {
                drop(soon(take(2, repo)).await.unwrap());
            }
        }
        // Both have to wait for others now, and the address goes on elsewhere.
        let a = soon(take(2, "a")).await.unwrap();
        let b = soon(take(3, "b")).await.unwrap();
        drop((x, y));
        for _ in 0..PASSES {
            drop(soon(take(1, "c")).await.unwrap());
        }
        drop((a, b));
        for turn in waiting {
            drop(soon(turn).await.unwrap());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn turns_in_a_repository_never_overlap_and_none_is_lost() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let turns = Arc::new(Turns::new(ONE_EACH));
        let busy: Arc<[AtomicUsize; 3]> = Arc::default();
        let all: Vec<_> = (0..64_usize)
            .map(|t| {
                let (turns, busy) = (turns.clone(), busy.clone());
                tokio::spawn(async move {
                    for i in 0..300_usize {
                        let n = (t * 7 + i * 5) % 11;
                        let repo = n % busy.len();
                        let address = from(u8::try_from(t % 5).unwrap());
                        let take = turns.take(address, to(&repo.to_string()));
                        // Some give up, before or after they are told to go.
                        let wait = match n {
                            0..4 => Duration::from_micros(50 * n as u64),
                            _ => Duration::from_secs(60),
                        };
                        let Ok(turn) = timeout(wait, take).await else {
                            continue;
                        };
                        let held = turn.unwrap();
                        assert_eq!(busy[repo].fetch_add(1, Ordering::SeqCst), 0);
                        tokio::task::yield_now().await;
                        busy[repo].fetch_sub(1, Ordering::SeqCst);
                        drop(held);
                    }
                })
            })
            .collect();
        for task in all {
            task.await.unwrap();
        }
        let queue = lock(&turns.queue);
        assert!(queue.total == 0 && queue.taken.is_empty() && queue.waiting.is_empty());
    }
}
