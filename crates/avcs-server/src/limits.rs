//! How much one request may ask for. An answer that refuses for one of these names it.

use std::time::Duration;

/// Bytes in the body of a write. Advertised as `batchMaxBytes`.
pub const BODY_BYTES: usize = 8 * 1024 * 1024;
/// Bytes in the body of `POST /objects/fetch`, which needs no login: enough for the longest list.
pub const FETCH_BODY_BYTES: usize = 1024 * 1024;
/// Objects in one batch.
pub const BATCH_OBJECTS: usize = 4096;
/// Oids in one `POST /objects/fetch`.
pub const FETCH_OIDS: usize = 4096;
/// Bytes of objects after which the answer to a fetch is cut short.
pub const FETCH_BYTES: usize = 4 * 1024 * 1024;
/// Names in the `signedBy` of one object.
pub const SIGNED_BY: usize = 64;
/// Objects in one request that are stored already, but with another signature.
pub const OTHER_COPIES: usize = 128;
/// Requests with such objects that one account may send in a minute.
pub const OTHER_COPIES_PER_MINUTE: usize = 60;
/// Redactions in one request. Each one rewrites a blob and waits for the disk.
pub const REDACTIONS: usize = 128;
/// Bytes of loose objects that are packed at once. A pack holds them in memory.
pub const PACK_BYTES: u64 = 256 * 1024 * 1024;
/// Names in one `POST /landed`.
pub const LANDED_NAMES: usize = 4096;
/// Names in the landed set of a repository.
pub const LANDED_TOTAL: usize = 65_536;
/// Bytes in one landed name.
pub const LANDED_NAME_BYTES: usize = 256;
/// Requests with a body at once, from receiving it until they are done.
pub const BODIES: usize = 64;
/// How long another one waits for a place before it is asked to try again.
pub const PLACE_TIME: Duration = Duration::from_secs(5);
/// `GET /events` requests waiting at once.
pub const WAITERS: usize = 1024;
/// How long a body may take to arrive.
pub const BODY_TIME: Duration = Duration::from_secs(60);
