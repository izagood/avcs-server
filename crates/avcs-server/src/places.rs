//! Places for what takes memory or time: so many in all, and so many for each address and each
//! repository, so that one of them cannot take what the others need.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::repo::lock;

/// Whoever shares places.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Key {
    /// Clients with one address.
    Address(IpAddr),
    /// Requests to one repository.
    Repo(String),
    /// Those of one address to one repository. They have as many places as the repository.
    /// Put first, it keeps those who wait for the repository from using up what the address
    /// has for others.
    AddressInRepo(IpAddr, String),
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
            Key::Repo(_) | Key::AddressInRepo(..) => self.share.repo,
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

    #[tokio::test]
    async fn waiting_for_a_repository_leaves_places_of_the_address_for_others() {
        let places = Places::new(Share {
            total: 4,
            address: 2,
            repo: 1,
        });
        let take = |n: u8, repo: &str, wait| {
            let ip = IpAddr::from([10, 0, 0, n]);
            let keys = [
                Key::AddressInRepo(ip, repo.into()),
                Key::Address(ip),
                Key::Repo(repo.into()),
            ];
            let places = &places;
            async move { places.take(&keys, 1, wait).await }
        };
        let now = Duration::from_millis(5);
        let long = Duration::from_secs(5);
        let held = take(1, "a", now).await.unwrap();
        let mut one = Box::pin(take(2, "a", long));
        let mut two = Box::pin(take(2, "a", long));
        for waiting in [&mut one, &mut two] {
            assert!(timeout(now, waiting).await.is_err());
        }
        drop(take(2, "b", now).await.unwrap());
        // Whoever gives up while waiting leaves nothing behind.
        drop(one);
        drop(held);
        drop(two.await.unwrap());
        assert!(lock(&places.keys).is_empty());
    }
}
