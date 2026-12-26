//! How much one request may ask for. An answer that refuses for one of these names it.

use std::time::Duration;

use avcs_store::PackLimit;

use crate::places::Share;

/// Bytes in the body of a write.
pub const BODY_BYTES: usize = 8 * 1024 * 1024;
/// Bytes in the body of `POST /objects/fetch`, which needs no login: 64 for each of [`FETCH_OIDS`],
/// of which an oid of the longest type there is takes 47.
pub const FETCH_BODY_BYTES: usize = 256 * 1024;
/// Objects in one batch. Nobody else writes to the repository until they are stored, so it has to
/// take less than [`PLACE_TIME`].
pub const BATCH_OBJECTS: usize = 500;
/// Bytes in the body of a batch that clients are asked to keep to, advertised as `batchMaxBytes`.
/// They go by bytes and not by objects, and [`BATCH_OBJECTS`] operations take about that much. More
/// is taken, up to [`BODY_BYTES`].
pub const BATCH_BYTES: usize = 256 * 1024;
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
/// Memberships of one repository that give a role, also those that were revoked since. All of them are
/// read again whenever one is added. A revocation is taken in any case.
pub const MEMBERSHIPS: usize = 10_000;
/// Redactions without effect that the answer to a write names.
pub const UNAPPLIED_NAMED: usize = 128;
/// What goes into one pack. It is held in memory, and whoever stores a membership or a redaction
/// waits meanwhile, for ten seconds at most. How long it takes depends on the number of objects.
pub const PACK: PackLimit = PackLimit {
    bytes: 64 * 1024 * 1024,
    objects: 1000,
};
/// The pause after each pack, for those who wait.
pub const PACK_PAUSE: Duration = Duration::from_millis(300);
/// Packs that are made in a repository before the others get their turn. What is left waits for the
/// next look.
pub const PACKS_AT_ONCE: usize = 32;
/// How often the list of members is read without keeping others from writing, when it changes
/// before redactions are applied by it. After that nobody else writes until it is done.
pub const ROSTER_ATTEMPTS: usize = 5;
/// Names in one `POST /landed`.
pub const LANDED_NAMES: usize = 4096;
/// Names in the landed set of a repository.
pub const LANDED_TOTAL: usize = 65_536;
/// Bytes in one landed name.
pub const LANDED_NAME_BYTES: usize = 256;
/// Bytes of memory that the JSON of a write may take once it is parsed, by a rough estimate; see
/// [`weight`](crate::weight). Lists of oids that fill a whole body take about 18 MiB.
pub const BODY_MEMORY: usize = 32 * 1024 * 1024;

/// Bytes in the `keyId` of a signature. Clients keep a key in a file with this name and a suffix,
/// and file systems take names of up to 255 bytes.
pub const SIG_KEY_ID_BYTES: usize = 256;
/// Bytes in the `alg` of a signature. The only one there is, `ed25519`, has 7.
pub const SIG_ALG_BYTES: usize = 32;
/// Bytes in the `sig` of a signature. One by ed25519 has 88 in base64.
pub const SIG_BYTES: usize = 128;

/// Bodies of writes that are received at once, when a member signed the hash that came before the
/// body. Whoever sends one waits here until it can be worked on.
pub const RECEIVING: Share = Share {
    total: 64,
    address: 16,
    repo: 48,
};
/// Bodies of writes that came without their hash, so that only the whole body tells who sent it.
pub const UNPROVEN: Share = Share {
    total: 64,
    address: 16,
    repo: 48,
};
/// Bodies of `POST /objects/fetch` that are received at once: apart from those of writes, as
/// they need no login. They are small, so there can be many.
pub const ASKING: Share = Share {
    total: 512,
    address: 16,
    repo: 384,
};
/// Writes that are received and wait for their turn in the repository, or have it.
/// One address has enough to keep its share of [`STORING`] at work.
pub const WRITING: Share = Share {
    total: 32,
    address: 8,
    repo: 16,
};
/// Writes that are parsed and stored at once. Each may take some four times [`BODY_MEMORY`].
pub const STORING: Share = Share {
    total: 4,
    address: 2,
    // Writes to one repository rely on being alone.
    repo: 1,
};
/// Reads that work at once.
pub const READING: Share = Share {
    total: 8,
    address: 4,
    repo: 6,
};
/// KiB of answers that wait to be sent, not counting small ones.
pub const SENDING: Share = Share {
    total: 256 * 1024,
    address: 64 * 1024,
    repo: 192 * 1024,
};
/// Up to this many bytes an answer is small: it goes into the buffer of its connection.
pub const SMALL_ANSWER: usize = 64 * 1024;
/// `GET /events` requests waiting at once.
pub const WAITING: Share = Share {
    total: 1024,
    address: 128,
    repo: 1024,
};
/// How long a request waits for a place before it is asked to try again.
pub const PLACE_TIME: Duration = Duration::from_secs(5);
/// The same for a request whose body is not read yet: it takes nothing but its connection, and
/// many may come from one address at once.
pub const BODY_PLACE_TIME: Duration = Duration::from_secs(8);
/// The same for those who waited for news and have to look what it is.
pub const WAKE_TIME: Duration = Duration::from_secs(30);

/// Entries in the tree of a `/reduced`. With more it is left out. Advertised as
/// `reducedTreeMaxEntries`.
pub const REDUCED_TREE: usize = 50_000;
/// Bytes in the answer to a `/reduced`. 60,000 operations and [`REDUCED_TREE`] files take about 10
/// MiB, without conflicts.
pub const REDUCED_BYTES: usize = 64 * 1024 * 1024;
/// Bytes in the answer to a `/reduced/blob/:oid` with a content that is stored under another oid. As
/// much as one address may have on its way, so that there is room for all of it before it is made.
pub const REDUCED_BLOB: usize = 64 * 1024 * 1024;
const _: () = assert!(REDUCED_BLOB <= SENDING.address * 1024);
/// Bytes that are read from the store for one such answer, with [`CONTENT_PART_LEAST`] for each part
/// at least. The largest content that can be sent takes about half of it in parts of 64 KiB.
pub const REDUCED_BLOB_READ: u64 = 128 * 1024 * 1024;
/// Entries of each list in a `/reduced` that tells what may be missing.
pub const NOTICES: usize = 100;
/// How long a view may be reduced. The largest that there may be should take about 15
/// seconds, by a calculation.
pub const FOLD_TIME: Duration = Duration::from_secs(30);
/// It may go on for a while after that, until it gets to where it looks at the time.
pub const FOLD_GRACE: Duration = Duration::from_secs(5);
/// How long a view that took too long is not tried again.
pub const FOLD_AGAIN: Duration = Duration::from_secs(300);
/// Requests that wait until another view is reduced: one is at a time, as it may take more than half
/// of the memory that the README asks for.
pub const FOLDS_WAITING: Share = Share {
    total: 32,
    address: 8,
    repo: 16,
};
/// How long each of them waits: longer than a reduction may take.
pub const FOLD_WAIT: Duration = Duration::from_secs(45);
const _: () = assert!(FOLD_WAIT.as_secs() > FOLD_TIME.as_secs() + FOLD_GRACE.as_secs());
/// Bytes in the body of `POST /finalize` and `POST /integrate`: names, oids and a signature.
pub const FINALIZE_BODY_BYTES: usize = 64 * 1024;
/// Requests to finalize or to integrate that wait for their turn among the reductions, or have it. Fewer than may
/// wait there, so that they do not keep others from reading.
pub const FINALIZING: Share = Share {
    total: 8,
    address: 2,
    repo: 2,
};
/// How long finalizing or integrating may take.
pub const FINALIZE_TIME: Duration = Duration::from_secs(30);
/// It may go on for a while after that. It does not look at the time while it checks the members and
/// lists the objects.
pub const FINALIZE_GRACE: Duration = Duration::from_secs(10);
const _: () = assert!(FOLD_WAIT.as_secs() > FINALIZE_TIME.as_secs() + FINALIZE_GRACE.as_secs());
/// How long somebody whose request took too long cannot finalize or integrate in that repository.
pub const FINALIZE_AGAIN: Duration = Duration::from_secs(300);
/// After a request that took this long, the same person has to wait for as long as it took.
pub const FINALIZE_LONG: Duration = Duration::from_secs(5);
/// Requests to integrate that one member may sign in a minute.
pub const INTEGRATIONS_PER_MINUTE: usize = 60;
/// Records of integrations that one member asked for in a repository. Each request leaves one, also
/// one that is refused when it has its turn.
pub const MEMBER_INTEGRATIONS: usize = 50_000;
/// Bytes in the answer to `POST /integrate`. Of a larger one the conflicts are told in short.
pub const INTEGRATE_BYTES: usize = 8 * 1024 * 1024;
/// Bytes in the answer to `GET /integrations/:ticket`.
pub const INTEGRATION_BYTES: usize = 1024 * 1024;
/// Bytes of a reduction that is held while the view is reduced again.
pub const FOLD_SPARE: usize = 64 * 1024 * 1024;
/// Bytes of reductions that are kept. The largest one fits.
pub const FOLDS_KEPT_BYTES: usize = 384 * 1024 * 1024;
/// Bytes of memory that what one member signed in a repository may take, with the contents that
/// their operations name, by an estimate: a third of what a reduction takes on. Operations that
/// were built on the same ones share that list, and those that name the same content share it.
pub const MEMBER_BYTES: u64 = 512 * 1024 * 1024;
/// Operations of one member in a repository. To be raised with the limit of a reduction.
pub const MEMBER_OPERATIONS: u64 = 50_000;
/// How many operations those of one member may name as what they were built on, counting each time.
pub const MEMBER_DEPS: u64 = 30_000_000;
/// Bytes in a path that an operation names. As much as Linux takes.
pub const PATH_BYTES: usize = 4096;
/// Bytes in JSON that the name of a new member may take.
pub const ACTOR_ID_BYTES: usize = 128;
/// Operations that one names as what it was built on.
pub const OPERATION_DEPS: usize = 16_384;
/// Bytes that each of them takes in a reduction. To be changed with the crates that reduce.
pub const OPERATION_DEP_BYTES: u64 = 96;
/// Bytes that a content takes in a reduction besides its own. To be changed with the crates that
/// reduce, like the next one.
pub const CONTENT_BYTES: u64 = 512;
/// The least that each part of a content counts for.
pub const CONTENT_PART_LEAST: u64 = 16 * 1024;
/// What a part of a content, or a content, counts for until it is here: clients make none that is larger.
pub const CONTENT_PART: u64 = 64 * 1024 + 3;
/// Bytes of lists of parts that are looked into for the operations that one request is refused.
/// After that, each member whose operations are in it has an equal share of as much again, less
/// what was looked into for theirs before.
pub const REFUSED_CONTENT_BYTES: u64 = 16 * 1024 * 1024;
/// The least that each such list counts for.
pub const REFUSED_CONTENT_LEAST: u64 = 4 * 1024;

/// How long the log says nothing more of an error that it told of.
pub const ERROR_AGAIN: Duration = Duration::from_secs(60);
/// Errors of one repository that are told apart in that time. The others are counted together.
pub const ERRORS_TOLD: usize = 20;
/// The same for each kind of error that has room of its own.
pub const CHECKS_TOLD: usize = 10;
/// Repositories whose errors are kept apart. Any others share the room of one.
pub const ERROR_REPOS: usize = 256;
/// Characters of an error that the log has.
pub const ERROR_CHARS: usize = 1000;

/// Connections at once. More wait until one ends.
pub const CONNECTIONS: usize = 4096;
/// Bytes of a request before its body, and of an answer on its way.
pub const HEAD_BYTES: usize = 64 * 1024;
/// How long a connection may take for that, or be idle. Longer than proxies keep idle ones, which
/// is a minute as a rule, so that none is closed while a proxy is about to use it.
pub const HEAD_TIME: Duration = Duration::from_secs(75);
/// How long a body may take to arrive, and in addition for each [`BODY_RATE`] bytes of it.
pub const BODY_TIME: Duration = Duration::from_secs(10);
/// Bytes of a body that have to arrive in a second.
pub const BODY_RATE: usize = 128 * 1024;
/// Whoever takes less than [`SEND_BYTES`] of an answer in this time is cut off.
pub const SEND_TIME: Duration = Duration::from_secs(30);
/// See [`SEND_TIME`]: 16 KiB in a second.
pub const SEND_BYTES: usize = 16 * 1024 * 30;
/// How long requests may go on after the server was told to stop.
pub const STOP_TIME: Duration = Duration::from_secs(10);
