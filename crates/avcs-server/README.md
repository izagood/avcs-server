# avcs-server (Rust)

A self-hostable, multi-repo server for the [avcs](https://github.com/izagood/avcs) protocol. It
replaces the [Node server](https://github.com/izagood/avcs-server/tree/1460aaf005fd4ce90d9482d5025d4ec9d31478dc) that was in
this repository, and speaks the same HTTP protocol.

What works: `/version`, `/have`, `/sync`, `/refs`, `/events`, `/landed`,
`/objects`, `/objects/batch`, `/objects/fetch`, `/reduced`, `/finalize`, `/integrate`, `/integrations`.

## Run

```sh
AVCS_SERVER_ROOT_KEYS=./root.pem cargo run --release
```

| Variable | Default | Meaning |
|---|---|---|
| `AVCS_SERVER_ROOT_KEYS` | required | File with the public key of the root (PEM), or several |
| `AVCS_SERVER_DATA` | `./data` | Data root: one store per `<org>/<repo>` |
| `HOST` | `127.0.0.1` | IP address to listen on |
| `PORT` | `8420` | Port |
| `AVCS_SERVER_PROXIES` | unset | Addresses of your reverse proxies, such as `127.0.0.1,10.0.3.7`; see [below](#reverse-proxy) |
| `AVCS_SERVER_PACK_AFTER` | `1000` | Pack a repository with this many loose objects. `0`: never |
| `AVCS_SERVER_READ` | `public` | `public`: everybody reads without a login. `members`: reads need the credential of a member, too |

## Who may do what

Every write needs an `AVCS-Sig` credential (avcs docs/26 §7) that names this repository. There is no
open mode.

- **Root**: whoever holds a root key. The first write to a new repository has to come from a root;
  usually it is a membership. Keep the private key off the server.
- **Members**: actors with a membership that a root signed. Admins and roots may send memberships,
  but only the signature of a root makes one count.
- **Readers** may not write.
- The name of a new member (`actorId`) takes up to 128 bytes in JSON (`actorIdBytes`, 413) and has no
  control characters (400). In a batch, only that membership is refused. Members with another name stay,
  and a revocation may have any name.
- A member has a ref `member:<actor>` if the name takes up to 202 bytes, with `/`, `%` and `\` as three each,
  and contains neither NUL, `.tmp-` nor `.tmp.new-`. For any other name there is none, and the log says so.
  Memberships and revocations count all the same: this server goes by them and not by the refs.
- A signed revocation ends its key for good. To bring somebody back, give them a new key.
- A revocation counts in the repository it was sent to. Send it to **every repository** where the key
  is a member.
- A revocation counts once it is answered with 200, in a batch with `"status": "stored"`. After a server
  was killed, it can be answered with 503 for about 30 seconds, like any write. Send it again until it is
  stored.
- What a member did before a revocation stays. `GET /unconfirmed` lists the objects that are signed only
  with revoked keys, and `/version` counts them (`unconfirmedObjects`), both only with the credential of a
  member or a root. It takes about a minute after the revocation until they are there. If somebody has a copy that another key signed, have them send
  exactly these objects again: it takes the place of the old one and is told to everybody. Clients do
  not do that by themselves, as they skip what the server has.
- A member has the highest role of all their memberships, so a new one with a lower role takes nothing
  away. To lower a role, revoke the key and enlist a new key with the lower role.

An operation, evidence, decision, approval, promotion, override, release or redaction is stored only
with the signature of a member it names, whose role allows it. Another member may pass it on.

An operation, evidence, decision, promotion or blob is stored only if it has all fields of its type, in
the form they have there. Otherwise the answer is 400. The same goes for an operation

- whose `body.kind` this version does not know,
- whose `blobOid` or `baseBlobOid` is not the oid of a blob. The blob may come later,
- with a path that is absolute or empty, or has an empty name, `.`, `..`, `.git` or `.avcs` in it, in upper
  or lower case. Without a path in the `body`, this goes for `target.entityId`.

A `sig`, on whatever object, holds `keyId`, `alg` and `sig` and nothing else, each a string of at most 256,
32 and 128 bytes. A blob has none.

**The hash of a body**: a write may say in `AVCS-Content-SHA256` what its body will be: the SHA-256 in
lowercase hex, the same that the credential signs. The server then checks who sends it before it
receives the body, and gives it a place that only writes with this header use. A body with another
hash is refused with 400. Without the header, a write works as before.

**Redactions** need the signature of an admin. The server applies them when everything in the request
is stored, and again at each start. One request may hold 128. A stored redaction has no effect while
no admin of now signed it, as after the key of that admin was revoked: the log names it, answers to
writes list it in `unappliedRedactions` (up to 128, those in the request first), and `/version` tells members how many there are. What it redacted
before stays redacted.

**Changing the root key**: memberships and revocations signed with the old one have no effect any
more. Sign them again with the new one, *revocations first*, or list both keys in the file.
`/version` tells members how many are left (`unverifiedMemberships`), and the log names the first at the start.
One that somebody else has a copy of with the signature of the new root can be sent again as it is.

**`/version`** tells everybody what the server can do. With the credential of a member or a root it also
tells how the repository is: `packFailed`, `unappliedRedactions`, `unconfirmedObjects`
and `unverifiedMemberships`, always all of them. If they are missing, the credential did not count.

## The state of a view

`GET /reduced?view=<name>` and `GET /reduced/blob/<oid>?view=<name>` answer like the Node server (avcs
docs/26 §6-4). Whoever may read may ask. What differs:

| | Node server | This server |
|---|---|---|
| `materializer` | that of the npm package | that of the crates |
| `ETag` | from the log and the refs | also from the root keys and the rules of this version |
| Unsigned or unknown members | counted by its own rules | only what a member signed counts |
| Something a protected head was built on is missing | left out | 409 |
| An operation of an unknown kind | 500 | left out, and named in `unknownOperations` |
| An operation whose content has not arrived | an error | left out, and named in `missingContents` |
| The first question | stores `view:main` | stores nothing |
| Many concurrent edits of one file | all merged | only a few of each person, and the others are named in `setAside` |
| Merging files takes too much | merged all the same | those that take the most are shown as they were finalized, and named in `unmerged` |
| An answer of more than 64 MiB | sent | sent with only the start of each `key`, `reason` and `file` in the conflicts and of each `file` in `setAside` and `unmerged` (up to 64 bytes in JSON), with every `purpose`, `regions` and `evidence` in the conflicts empty, and without their `requiredOwners`, with `conflictTextOmitted: true`. Then an empty or missing value does not mean that there is none: the operations tell their purpose, the contents of the `ops` which lines overlap, and the policy who the owners are. Nor is such a start to be taken for a path: it may be that of another file. The `id` of a conflict, the `ops` of a file and the `operation` of an edit that is set aside are whole and tell which it is. If it still takes more, also without the tree, with `treeOmitted: true`, and after that 422 |
| `/reduced/blob` of a content that was redacted | what the redaction left in its place | 410 |
| `/reduced/blob` of a content of about 48 MiB or more that needed no merge | sent | 422 with the oid of the stored `blob`, which `/objects` has in parts |
| `/reduced/blob` of a content that needed no merge and takes more than 128 MiB to read, counting 16 KiB for each of its parts at least | sent | the same, with the limit `reduced_blob_read` |

More fields tell what waits and why files may be missing, each `{ "count", "first": [...] }` with up to 100 entries.
They are there only if there is something to tell, and the reference client passes them on:

| Field | Entries | What it is about |
|---|---|---|
| `setAside` | `operation`, `file`, `by`, `limit` | Edits that wait for a decision only because there would be too much to merge: the one named in `limit`. `by` are the members who answer for it. They are in no conflict. Show them to the user |
| `unmerged` | `file`, `limit` | Files that are shown as they were finalized, for the same reason. There can be some without any `setAside`. Show them to the user |
| `unknownOperations` | `oid`, `kind` | Operations that this version does not know |
| `missingContents` | `operation`, `oid` | Operations that wait for the blob `oid` |
| `overlongOperations` | oids | Operations that do not count and name too many others to keep track of. What was built on them waits |
| `pendingOperations` | oids | Operations that wait for another operation, or were built on one that waits. Those in the three lists before it are not counted again. If more than 1,000 are in `overlongOperations`, `first` is empty |
| `malformedObjects` | oids | Objects that were left out, as they lack the form of their type |
| `absentElsewhere` | `oid`, `namedBy` | What the protected heads of other views were built on and is not here, or is there but cannot be used |

`governed: false` says that there are no members and nothing was checked. A server has a root key, so
it is not expected here.

If there is no answer, `code` says why. The log has the details, such as whose key it is about.

| Status | `code` | What it means |
|---|---|---|
| 409 | `incomplete` | Something that a protected head was built on is not here. Send it |
| 422 | `too_much` | The view is over a limit, which is named in `limit` and `max` |
| 422 | `too_much_settled` | The same, for what was finalized alone: nothing that waits is the reason |
| 422 | `malformed`, `unknown_kind` | The view rests on an object that cannot be used, or on a damaged copy |
| 410 | `redacted` | Only of `/reduced/blob`: the content was redacted |
| 500 | none | The repository could not be read, or a revocation or a pack that was there is not there any more. See [below](#repair-a-damaged-pack) |
| 503 | `stopped` | It took longer than 30 seconds. It is not tried again for five minutes |
| 503 | none | Too many wait, or the repository changed meanwhile. Ask again |

One view is reduced at a time in the whole server, and nobody else is kept from reading or writing
meanwhile. Up to 32 requests wait up to 45 seconds for their turn. The next one is for the repository that
had the least time lately. So an answer can take 80 seconds: let the proxy wait for that long. If something
is written while a view is reduced, it is reduced again as long as there is time, and otherwise the answer
is the state from before that, with its `cursor`. The answer is kept until something changes. **Give the server 8 GB of memory**: a reduction may need more
than half of it, and the rest is for the requests meanwhile and for the answers that are kept.

## Finalizing

`POST /finalize` with `{ view, newCheckpoint, parentHead, by, sig }` makes a checkpoint the protected head of
a view. The answer is `{ finalized: true, head }`, or `{ finalized: false, reason, code }`. The request and both
answers are those of the Node server (avcs docs/26). `sig` has to be the signature of `by` over
`finalize:<view>:<newCheckpoint>:<parentHead>`. What differs:

| | Node server | This server |
|---|---|---|
| Who may, in a view without a protection | everybody who may write | a maintainer |
| A root key, and a repository without members | like everybody | 422 `role`: a root key has no role of its own. Let the root appoint a maintainer, which may be the root itself |
| Required checks | what the checkpoint says of itself | the evidence that is stored |
| Approvals | of every reviewer | not those of who wrote what is new |
| The tree and the history of the checkpoint | only operations may not be missing | the tree has to be the one that the operations give, and intents and contents have to be here, too |
| A checkpoint that lacks something of the head | taken | 422 `rollback`, unless the protection allows to force |
| A checkpoint whose history has something that is left out, because there would be too much to merge | merged all the same | 422 `unmerged` |
| A view that is not there | taken | 422 `no_such_view` |
| `code`, and `objects` (`{ count, first }`, up to 100) | none | with every refusal, and with those that are about objects |
| A checkpoint that is not there or is none | 500 | 422 |
| Time | no limit | 30 seconds |

| Status | `code` | What it means |
|---|---|---|
| 409 | `head_moved` | The head is not `parentHead`. Make a new checkpoint. If the head is `newCheckpoint`, an earlier request was carried out |
| 422 | `too_much` | The view is over a limit of `/reduced` |
| 422 | `missing_object`, `malformed` | The checkpoint, or something that it needs, is not here or cannot be used |
| 422 | `unmerged` | There would be too much to merge. `objects` are the edits of the checkpoint's history that are set aside, and `files` (`{ count, first }`) the paths that are not merged and where something of that history waits for a decision. What is not in the history does not matter here. Choose or reject them with a decision |
| 422 | `unusable_name` | The name of the view takes more than 204 bytes, or has a NUL, `.tmp-` or `.tmp.new-` in it. `/`, `%` and `\` take three bytes each |
| 422 | any other | The rules of the repository do not allow it. `reason` says why |
| 503 | `busy` | Others are first, or the repository changes all the time. Send it again |
| 503 | `stopped` | It took too long. The same key cannot finalize or integrate in this repository for five minutes. `/reduced` and other keys go on |

The role and the signature are checked before a request waits, and again when it has its turn. It waits with those
of `/reduced`: one is worked on at a time. Each key has one request in a
repository at a time, and after one that took more than five seconds it waits for as long as that took. Others
write to the repository meanwhile. `/events` tells of the new head.

## Integrating

`POST /integrate` with `{ view, checkpoint, by, ticketId, sig }` joins a checkpoint with the protected head of a
view, whatever that is by now. `GET /integrations/<ticketId>?view=<name>` tells what came of it last. Requests and
answers are those of the Node server (avcs docs/17 and docs/26). `/version` says `integrate: true`.
`sig` has to be the signature of `by` over `integrate:<view>:<checkpoint>:<ticketId>`.

| Status | `verdict` | What it means |
|---|---|---|
| 200 | `advanced` | `head` contains the checkpoint. The same request again gets the same answer |
| 202 | `queued` | Another ticket, `behindTicket`, waits for its checks. Ask again after `retryAfterMs` |
| 409 | `conflict` | `packet.conflicts` have to be decided first |
| 422 | `rejected` | `reason` and `code` say why. The codes are those of `/finalize`, and the two below. `unusable_name` is about the names of the view and the ticket together, which take up to 196 bytes: ask with a shorter `ticketId`. Without one the ticket takes 64 |
| 428 | `needs_evidence` | `requiredChecks` have to pass for `treeHash`. Then send the same request again |
| 413, 429 | `rejected`, `code: "too_many"` | Over a [limit](#limits) |
| 503 | `rejected` | `busy` or `stopped`, as with `/finalize`. Send the same request again |

What differs from the Node server:

| | Node server | This server |
|---|---|---|
| Who may, in a view without a protection | everybody who may write | a maintainer |
| What is looked at first | whether the checkpoint is there, then the ticket, then who else waits, and the role after that | the form of the request, the signature and the role, then the ticket and who else waits, and then the checkpoint. So whoever lacks the role gets 422 `role` in place of an earlier success or of `queued` |
| No signature of a member, or a role that is too low | the role is refused, and recorded | both are 422 `role`, and there is no record. If the role is lost while the request waits, there can be one |
| A ticket that succeeded, for another checkpoint | the earlier success | 422 `ticket_used` |
| `ticketId` | any text | 1 to 128 letters, digits, `.`, `_` and `-`, or else 400 |
| `dryRun` | not part of the protocol | 422 `dry_run`, and nothing is done. There is no preview |
| The checkpoint is not there or is none | 422, or 500 | 422 `missing_object` or `malformed`, without a record |
| Checks, approvals, tree and history | | as with [`/finalize`](#finalizing) |
| A view that is not there | taken | 422 `no_such_view` |
| `code`, and `objects` or `files` | none | with every refusal, and with those that are about them |
| An answer with conflicts of more than 8 MiB | sent | sent with `conflictTextOmitted: true` and `conflictCount`: without `regions` and `priorDecisions`, with every `purpose` empty, and with as many conflicts as there is room for |
| A record of more than 1 MiB | sent | sent without `conflictKeys` and with `conflictKeysOmitted: true`. If it still takes more, 422 with its oid in `integration` |
| Time | no limit | 30 seconds |

A request waits like one to `/finalize`, and the two count together: each key has one of either in a repository at a
time, and the wait after one that took long is for both. If a request is stopped, neither the head nor
the queue has changed. If there was no answer, send the same request again: what was begun is completed.

Whoever may read may ask for a ticket.

## Limits

Over a limit the answer is 413 with its name in `limit`; the values are in
[`limits.rs`](./src/limits.rs). `503` and `429` carry `Retry-After`. One key can sign 10,000 requests in
five minutes. A repository takes 10,000 memberships that give a role (`memberships`), and any number of
revocations. A batch holds up to 500 objects (`batchObjects`): with more, none of them is stored, so send them
in several requests. `/version` asks for batches of up to 256 KiB (`batchMaxBytes`), which about 500 operations
take; a body of up to 8 MiB is taken all the same, such as one with a large blob.

What one member signed in a repository has limits of its own, below those of `/reduced`:

| `limit` | At most | What counts |
|---|---|---|
| `memberBytes` | 512 MiB of memory, by an estimate | Operations, evidence, decisions, approvals, promotions and overrides, and the intents and contents that the operations name, also as `baseBlobOid`. Operations with the same `causalDeps` share them: the list counts once, with 96 bytes for each name. A content counts once, too, at the size it has when it is put together: each of its `chunks` every time, with 16 KiB or more. A chunk that is not here yet counts as 64 KiB, and so does a content |
| `memberOperations` | 50,000 | Operations |
| `memberOperationDeps` | 30,000,000 | Names in the `causalDeps` of all operations, each time |
| `operationDeps` | 16,384 | Names in the `causalDeps` of one operation |
| `pathBytes` | 4,096 | Bytes in a path of one operation, or in the `entityId` of its target |
| `refusedContentBytes` | 16 MiB in one request | Lists of `chunks` that are looked into for operations that are then refused, each 4 KiB or more. After that, each member who signed operations of the request that name a content has an equal share of another 16 MiB, less what was looked into for theirs before. Send the rest again in another request |

All keys of the member that count are added up. Over a limit, what is new and would count is refused with
413, and the log names the member once. What is stored stays and is read as before, and memberships,
revocations and redactions are always taken. An intent that operations name, or a blob of a content that
they name, is refused only if none of the members who signed them has room for it. If one has, it is taken and counts for all of them, even if that puts
another over the limit. To make room, revoke the key and enlist a new one: what the old key signed counts for the
limits no more. **Nor does it count in a view**, but for operations that were finalized or promoted, until it
is signed again. So a `pass` may have to be given again before what needs one can be finalized.

A member can ask to integrate 60 times in a minute (429), and for 50,000 records in a repository
(`memberIntegrations`, 413). Every answer but `queued` leaves one, except for a request that is refused before it
waits and one that had succeeded already. What was done is told also over that limit. Then another
member has to ask, or `/finalize`.

After a start, what is there is counted in the background, and until then only `operationDeps` is enforced.
What is damaged is left out, and the log names it. If there is too much in a view, the log names the
keys that signed the most of it, with the bytes, the operations and the names in their `causalDeps`. Take that
as a hint where to look: it does not say that somebody did wrong, so revoke no key for it alone.

Receiving the bodies of writes with and without `AVCS-Content-SHA256`, receiving those of `/objects/fetch`, writing, reading, sending large
answers and waiting for `/events` each have their own places: so many in all, for each address and for
each repository. A request waits up to five seconds for one, or eight before its body is read, and then
gets a 503. A read whose answer has no room yet gives its place to others while it waits. `bodyMemory` limits the memory that a parsed
body takes, by an estimate: a full body of file content or of oids is below it. A client that sends or
takes data too slowly is cut off. When the server is told to stop, requests have ten seconds to finish.

## Reverse proxy

Do not let clients connect to this server directly. Put a reverse proxy in front that

- does TLS,
- cuts off slow connections and limits how many one address can have,
- appends the address of the client to `X-Forwarded-For`, or sets it.

Name the proxy in `AVCS_SERVER_PROXIES`. The limits then count for the last address in that header that is
not one of your proxies. From any other peer the header is ignored. Without the setting, all clients behind
the proxy share the limits of one address. IPv6 addresses count by their first 64 bits.

**Name only the proxies**, each by its address. Do not name a network such as `10.0.0.0/8` that clients can
be in as well: whatever has an address in it is believed, and can choose the address it counts for. If the
address of a proxy changes, give it a fixed one, or a small network of its own that nothing else can join.

The server warns in the log, once for each peer, when the settings do not seem to fit:

| The log says | What to do |
|---|---|
| a peer *says that it is a proxy* | If it is yours, add its address to `AVCS_SERVER_PROXIES` |
| a proxy *sends no X-Forwarded-For* | Let the proxy append the address of the client |
| it *does not end with an address* | Let the proxy append the address alone, without a port |
| it *names only addresses in AVCS_SERVER_PROXIES* | Take out networks that clients are in |

Look for these after every change of the proxy. Requests for `/healthz` cause none. Nothing is said if
a proxy that is not named sends no header at all.

## Operation

- **Disk**: the data directory needs hard links and an atomic swap of two files. The server checks
  this and does not start without them. A local disk or a Docker volume works. Do not use a bind
  mount of Docker Desktop or a network file system.
- **One server** at a time per data directory. A second one does not start.
- **Memory**: on Linux with glibc, the server sets `MALLOC_ARENA_MAX=2` for itself and starts itself once
  more with it, as the same process. If you set that, or `glibc.malloc.arena_max` in `GLIBC_TUNABLES`,
  your value stays. If the log warns that this failed, set `MALLOC_ARENA_MAX=2` in its environment.
  Do not give the program file capabilities, setuid or setgid: glibc then ignores the setting, and the log
  says that it has no effect. For a low port, use the proxy. `AVCS_SERVER_STARTED_AGAIN` is how the
  server remembers that it has done this; do not set it.
- **Start**: before it listens, the server cleans up after a killed one and checks every repository.
  After a crash this can take over 70 seconds, and longer with much data. Set the start timeout of
  your supervisor accordingly. A large pack without an index is read as a whole at every start, which
  takes some seconds more for each 100 MB and more memory than the pack is large.
- **Packing**: once a minute the server looks for repositories with many loose objects and puts those
  into packs under `.avcs/packs`, up to 1,000 objects or 64 MiB in each, with a short pause after each.
  After 32 packs the other repositories get their turn, and it goes on a minute later. Blobs stay loose. Requests go on meanwhile; a write that has to
  choose between two copies of an object can get a 503 if it waits for more than ten seconds. If
  packing fails, the log says why, `/version` says `packFailed`, and it is tried again after ten
  minutes. While a pack is missing that was there before, nothing is packed: go on
  [as below](#repair-a-damaged-pack). If the server is killed on the way, the next start puts things right and says so. A pack that
  it had not finished is then in `.avcs/damaged`, if all that is in it is elsewhere, too. Nothing reads it
  there.
- **Damage**: a repository in which something is damaged, or whose check fails, answers 503 and the log
  says why. The others are served. `/version` tells everybody whether there is such a repository
  (`unservedRepositories`), but not which. Make a copy of it before you repair anything.
- **Errors**: when a request fails for a reason that the answer does not tell, the log does, with the name
  of the repository. The same error is told at most once a minute for each repository, with how often it
  came up since the last line. Of many different ones the log tells the first, and counts the others.
  Memberships and packs that are not there any more are told apart from all other errors: each time the
  log names the first that is missing, so look again after you put it back.
- **Left out**: records and files that are not damaged but no objects to this server, such as ones that
  nest too deeply, do not keep a repository from being served. The log says at each start how many there
  are and names the first. They are listed in `/have`, but nobody gets them.
- **New members**: within about a minute after a membership is stored, the server looks whether another
  stored copy of an object is the better one now. Requests go on meanwhile, but if there are many such
  copies, a write that has to choose between copies can get a 503. If this finds that an object may have
  lost its signature, the repository is not served any more.
- **Members**: once a minute the server compares the memberships that are stored with those it goes by, and
  reads them again if they differ. The log says so. If they are the same, nothing is read again.
- **Repositories of other programs** are not opened before you have them [taken over](#take-over-a-repository).
  `avcs-server.json` in `.avcs` tells which are. Do not write that file yourself, and do not let another
  program write to these directories: not everything it could change about members is noticed.

## Take over a repository

`avcs-server adopt` takes over repositories that the Node server made, in place:

1. Before you begin: if an admin made redactions that nest deeply, let them make flat ones. Let the root
   list every key that it ever revoked in this repository, from its own records, and sign a
   revocation for each of which it has none any more. `adopt` cannot tell in every case that one is
   missing. Stop the Node server, and see to it that nothing else writes to its data directory.
   Look at the numbers of the packs in `.avcs/packs` of each repository, too: `pack-0`, `pack-1` and so on.
   If one is left out, a pack may be missing. Compare with the backups that you have, and put back what is
   missing [as below](#repair-a-damaged-pack), before you go on. If no backup has it, the pack may never have
   been finished, which does no harm. If the last pack is missing, the numbers do not show it.
2. Make a backup of the data directory, and keep it until everything below is confirmed. The next step
   changes the repositories.
3. Run this with the settings that the server will have, for one repository after the other. In
   `decisions.json` are all revocations from step 1 under `store`, [like this](#decide-about-memberships);
   those that are there already do no harm. Without any, leave `--decisions` out, and you can name several
   repositories at once:

   ```sh
   AVCS_SERVER_ROOT_KEYS=./root.pem AVCS_SERVER_DATA=./data \
     avcs-server adopt --decisions decisions.json acme/web
   ```

   It first looks whether there are memberships that somebody has to [decide about](#decide-about-memberships).
   Then it cleans up, sees to it that the best copy of each object is read, checks everything, completes the
   logs, marks the repository as one to be served, and applies the redactions. This can take long if there
   are many copies to replace. If it is killed, run it again with the same arguments: it goes on with what is
   left. One repository that fails does not keep the others from it.
4. Read what it says. Of what is *left out* or *has no effect*, an admin checks the redactions, as what they were to
   evict is still there: go by the **number**, as only the first are named. It also tells how many *names of
   members or authors* no new member could have, and the first of them. They stay as they are.
5. Start the server. Memberships that no root key of this server signed have no effect; `/version` tells
   members how many there are (`unverifiedMemberships`). Get signed copies from who has them, or sign them again.

**If it fails**, the repository is not served, and what it had to change by then depends on what it says:

| It says | What may have changed | What to do |
|---|---|---|
| somebody *has to decide about* memberships | Nothing, or the same as in the next row: some memberships are seen only after it has cleaned up, and the message does not tell which it was | Decide, and run it again |
| anything else, or it was killed | Temporary files are gone or were put in their place as objects, some objects are read from a better copy, the logs are complete, memberships from your file are stored. Refs and the content of blobs are as before, unless `.avcs/avcs-server.json` is there | See [below](#repair-a-damaged-pack) if something is damaged, and run it again |

**To go back to the Node server** after `adopt` has run, always put the **backup** of the repository back first,
whatever `adopt` said: the whole directory `<data>/<org>/<repo>`, in place of the one that is there. A repository
that `adopt` was not run on needs none of this. If you put packs back into the
repository before you made that backup, there is no way back yet: `adopt` did not go through on the backup, so
do not let the Node server write to it.

### Decide about memberships

The Node server goes by the one membership that the ref `member:<actor>` points at. This server counts all
that a root signed, until a root revokes the key. So `adopt` names **every** membership that would give
somebody more than before, and every revocation that no root signed, and does not go on until each is
settled:

| It names | If it is right that the key or role has ended | If not |
|---|---|---|
| a membership that *goes beyond the ref* | `store` a revocation of the key | `count` it |
| one that *revokes a key without the signature of a root* | `store` a revocation of the key | `ignore` it, and `count` the memberships of that person that are right |

**Ask an admin about each.** What a ref points at is a hint and no proof: refs are not signed, and a clone takes
them from its server. Memberships that came in over HTTP have no ref, though they may be right.

If a ref points at a revocation that no root signed, `adopt` names **all** memberships of that person, and
does so also after you `ignore` the revocation. It shows the role that the revocation names. That role is
**not signed** either, so do not go by it: ask which keys and roles the person had last, and settle each.

Write the decisions to a file, by oid, and run `avcs-server adopt --decisions decisions.json acme/web`:

```json
{
  "ignore": ["membership_…"],
  "count": ["membership_…"],
  "store": [{ "type": "membership", "revokedAt": "…", "sig": {} }]
}
```

- In `store` are whole memberships that the **root signed**. A revocation is the membership with a `revokedAt`,
  signed anew. The private key of the root does not have to come near the server.
- A revocation ends the key for good, with every role. For somebody whose role was *lowered*, `store` the
  revocation and also a membership with a **new key** and the lower role.
- What is not in the file stays open, and `adopt` names it again. What you ignore or count is kept in
  `.avcs/avcs-server.json`. If that was a mistake, let the root send a revocation.

If another program writes a revocation to a repository that this server has already taken over, the server
does not serve it from the next start on. Settle it in the same way, with `adopt`. If it changes only a key
or a role, the server cannot tell who is right. It logs a warning at the next start that a ref *points at*
another membership than it should, and goes by its own rules. The warning can also come after the server was
killed or the root keys changed.

Operations that nobody signed come along with the directory, and everybody can read them. They cannot be
sent to this server: it rejects them, and stores what else is in the request. Clients do not
send what the server has.

**Not possible yet**: to accept such operations into a view, and so to finalize them. Until then, use a repository that
has any only to try this out, and keep the Node server and the backup for work.

## Repair a damaged pack

The log names what is damaged, or the first of it: an object, an index `pack-<n>.idx` that does not fit its
pack, or a pack `pack-<n>.pack` that has no index though something in it is nowhere else. If a pack is
missing or damaged, it can also name an object that *may have lost its signature*, or memberships that
*the object log names* but that are not there. The other repositories go on.

**Do not delete, edit or rename anything in `.avcs`**, not even a file that the log names, unless a step
below says so. There is no
command yet that saves what is left in a damaged pack, so put the files back from a backup.

1. Stop the server. Copy the whole directory `<data>/<org>/<repo>` to another disk, and work on the
   original only.
2. If there is a backup, compare its `.avcs/packs` with the one of the repository, **by content and not only
   by name**: `diff -rq <backup>/.avcs/packs <data>/<org>/<repo>/.avcs/packs`. For each number `<n>` in the
   backup, look at `pack-<n>.pack` and `pack-<n>.idx` together:

   | In the repository | What to do |
   |---|---|
   | Both are as in the backup | Nothing |
   | At least one is missing, and none differs | Put **both** back under their names |
   | At least one differs, whatever the other is | **Replace nothing.** Copy both from the backup under a new number, the same for both: `pack-7.pack` and `pack-7.idx` |

   In this table, a `pack-<n>.pack` that is empty counts as missing, and may be replaced. If the one in the
   backup is empty, there is nothing to put back for that number. Always take both files of a pack from the
   same backup, and go on in this order:
   1. Put back all that go under their own names.
   2. Then copy the others, each under the **lowest** number of which the repository has neither file,
      not even an empty one.
   3. If a number below the highest one is still left out, so that neither file is there, take its name with
      an empty file: `touch pack-<n>.pack`. Do this for each, and look again whenever you moved something.
   4. Start the server where nobody else can reach it. For a repository that is not taken over yet, go on with
      [taking it over](#take-over-a-repository) instead, and read "serves" below as "`adopt` is done". If it serves the repository, the files that you did not
      replace were other packs, and you are done with this backup.
   5. If the log still names a pack that you copied under a new number by its **old** number, or says that
      an object in that pack is damaged, stop the server. `grep -l <oid> .avcs/packs/*.idx` tells which packs
      have an object. Look whether both copies are there under the new number. Only then move the two files
      with the old number out of `.avcs/packs`, to a place outside of `.avcs`, and do step 3 again. This is
      the one case in which you take something out of `.avcs`. Start the server as before.
   6. If it now says that memberships are missing, the damaged pack had something that the backup lacks: go on
      with the step for missing memberships below. Otherwise compare `/have` with `.avcs/objlog`, and the
      revocations with the records of the root. Have members send again what is missing, before you let others
      reach the server.
   7. If the log warns that a ref `member:<actor>` *points at* another membership than it is set to, take it
      that a revocation is missing, also if the server serves the repository. Let nobody else reach the
      server until you compared the revocations with the records of the root, and the root revoked again
      every key that should be revoked and is not.

   The number of a pack can be used again when both of its files are gone, so another pack may have the
   name now, which is needed as well. Begin with the newest backup, and do the same with an older one if
   something is still missing: its packs are as good, as nothing in a pack ever changes. Leave packs alone
   that the backup does not have.

   **Do not let the Node server write to a repository that you put packs back into** before this server has
   opened it to the end: `adopt` said that it is done, or, if it was taken over before, the server serves it.
   After that, what is said about [going back to the Node server](#take-over-a-repository) holds.

   Do not put back the whole repository from a backup that is older than its last write: what came since,
   also revocations, would be missing. If the repository is still not served, go on with what the log names
   now.
3. If the log says only that memberships are missing, ask the root and the members for these, by oid. If
   somebody has **every one** of them with the signature of the root, stop the server and store them with
   `adopt --decisions`, under [`store`](#decide-about-memberships). It fails for as long as one is missing.
   Then start the server, and have members send again what else `.avcs/objlog` names and `/have` does not.
4. If neither helps, build the repository anew, in a second server that nobody else can reach. The
   damaged one can stay where it is meanwhile: it answers 503, and the others are served.
   1. Start another server with the same root keys, an empty `AVCS_SERVER_DATA` on the same disk,
      `HOST=127.0.0.1` and another `PORT`, on a machine where only operators can log in. Put no proxy in
      front of it. `AVCS_SERVER_READ=members` is no substitute, as members could still write.
   2. Collect the objects from the clones of members:
      - every membership with `revokedAt`, also those that the old `.avcs/objlog` does not name,
      - of all else only what the old `.avcs/objlog` names. Do not take in others.
   3. Look for each `membership_` that the old `.avcs/objlog` names and that nobody has. Take it for a
      revocation until you know better: compare with the records of the root and with the `member:*` refs
      in the old `.avcs/refs`. If the key was revoked, let the root sign a new revocation for it. If you
      cannot tell what a missing one was, let the root confirm each key that will count, and revoke
      those that it cannot confirm.
   4. If there is a revocation of a key but no membership without `revokedAt`, let the root sign a new
      membership for this key, with the role it had. It goes with the first step below.
   5. Look for each `redaction_` that the old `.avcs/objlog` names and that nobody has. What it redacted are
      the blobs in the old `.avcs/objects` whose `redactionOid` names it. Let an admin sign a new redaction
      for each of them, or the redacted content can come back from a clone. It goes with the redactions
      below.
   6. Let the root send them to the same `<org>/<repo>`, in this order, each step complete before the
      next:
      1. the memberships **without** `revokedAt`,
      2. everything else but redactions,
      3. the redactions, at most 128 in a request. The answers must not list any in
         `unappliedRedactions`. One that no admin signed is `rejected`: if it had no effect in the old
         repository either, go on without it,
      4. **last, all revocations**: the memberships with `revokedAt`, old and new.

      A batch answers 200 even if it refuses some objects, so look at each result: `status` has to be
      `stored`, and `oid` the one of the object that you meant to send. If it is another one, the copy
      was not the original: start over with an empty directory and without that copy. Send the names
      landed by `POST /landed` again, too.
5. Compare before anybody else can reach it. `/have` of the new repository has to contain every oid that
   the old `.avcs/objlog` names, apart from those that nobody has any more, and every revocation. Look at
   the `membership_` and `redaction_` ones first. Do not go on until all revocations are there.
6. Stop both servers. Move the damaged `<data>/<org>/<repo>` out of the data directory, move the new one
   to its place, and start the server.
7. Tell everybody who has a clone to delete `.avcs/sync-cursors.json` in it before the next pull or sync.
   It holds positions in the log of the old repository. The next pull compares everything once and
   makes the file again.

If the server answers 500 to requests with a login or to `/reduced`, and the log names a membership or a
pack, stop it and go on as above. In any case, compare `.avcs/packs` with the backup as in step 2, also if
the server serves the repository.

## Develop

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

The tests in TypeScript compare it with the Node server. They need Node 22.6 or newer.
[`tests/reference.sh`](./tests/reference.sh) fetches that server and the conformance suite from the last
commits that have them:

```sh
crates/avcs-server/tests/reference.sh
cargo build
node --experimental-strip-types crates/avcs-server/tests/finalize.ts "$PWD/target/debug/avcs-server"
```

CI also runs the avcs conformance suite; [`tests/conformance.ts`](./tests/conformance.ts) prepares it. And
it takes over repositories that the reference implementation made: [`tests/adopt.ts`](./tests/adopt.ts). [`tests/finalize.ts`](./tests/finalize.ts) and
[`tests/integrate.ts`](./tests/integrate.ts) ask both servers the same.
