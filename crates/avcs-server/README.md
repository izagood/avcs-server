# avcs-server (Rust)

A self-hostable, multi-repo server for the [avcs](https://github.com/izagood/avcs) protocol. It
speaks the same HTTP protocol as the Node server in this repository and is meant to replace it.

**In progress.** What works: `/version`, `/have`, `/sync`, `/refs`, `/events`, `/landed`,
`/objects`, `/objects/batch`, `/objects/fetch`. Not served yet, and answered with 404, which tells a
client to do without: `/finalize`, `/integrate`, `/integrations`, `/reduced`.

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
- A signed revocation ends its key for good. To bring somebody back, give them a new key.
- A revocation counts in the repository it was sent to. Send it to **every repository** where the key
  is a member.
- A revocation counts once it is answered with 200, in a batch with `"status": "stored"`. After a server
  was killed, it can be answered with 503 for about 30 seconds, like any write. Send it again until it is
  stored.
- What a member did before a revocation stays. `GET /unconfirmed` lists the objects that are signed only
  with revoked keys, and `/version` counts them for members (`unconfirmedObjects`); it takes about a minute after
  the revocation until they are there. If somebody has a copy that another key signed, have them send
  exactly these objects again: it takes the place of the old one and is told to everybody. Clients do
  not do that by themselves, as they skip what the server has.
- A member has the highest role of all their memberships, so a new one with a lower role takes nothing
  away. To lower a role, revoke the key and enlist a new key with the lower role.

An operation, evidence, decision, approval, promotion, override, release or redaction is stored only
with the signature of a member it names, whose role allows it. Another member may pass it on.

**Redactions** need the signature of an admin. The server applies them when everything in the request
is stored, and again at each start. One request may hold 128. A stored redaction has no effect while
no admin of now signed it, as after the key of that admin was revoked: the log names it, answers to
writes list it in `unappliedRedactions`, and `/version` tells members how many there are. What it redacted
before stays redacted.

**Changing the root key**: memberships and revocations signed with the old one have no effect any
more. Sign them again with the new one, *revocations first*, or list both keys in the file.
`/version` tells members how many are left (`unverifiedMemberships`), and the log names them at the start.

**`/version`** tells everybody what the server can do. With the credential of a member or a root it also
tells how the repository is: `packFailed`, `tooLargeToPack`, `unappliedRedactions`, `unconfirmedObjects`
and `unverifiedMemberships`, always all of them. If they are missing, the credential did not count.

## Limits

Over a limit the answer is 413 with its name in `limit`; the values are in
[`limits.rs`](./src/limits.rs). `503` and `429` carry `Retry-After`. One key can sign 10,000 requests in
five minutes.

Receiving bodies, writing, reading, sending large answers and waiting for `/events` each have their own
places: so many in all, for each address and for each repository. A request waits up to five seconds for
one, or eight before its body is read, and then gets a 503. A read whose answer has no room yet gives its
place to others while it waits. `bodyMemory` limits the memory that a parsed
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
- **Memory**: on Linux with glibc, start the server with `MALLOC_ARENA_MAX=2` in its environment. Without
  it, memory that was used for large answers is kept for each thread, and the process can grow to more
  than 1 GiB although little of that is in use.
- **Start**: before it listens, the server cleans up after a killed one and checks every repository.
  After a crash this can take over 70 seconds, and longer with much data. Set the start timeout of
  your supervisor accordingly.
- **Packing**: once a minute the server looks for repositories with many loose objects and puts those
  into one file under `.avcs/packs`. Blobs stay loose. Requests go on meanwhile; a write that has to
  choose between two copies of an object can get a 503 if it waits for more than ten seconds. If
  packing fails, the log says why, `/version` says `packFailed`, and it is tried again after ten
  minutes. If the server is killed on the way, the next start puts things right and says so. More than
  256 MiB of loose objects are not packed, as they would have to fit into memory: the log and `/version`
  (`tooLargeToPack`) say so. The repository is served as before, but each object stays a file of its own.
- **Damage**: a repository with damaged or foreign files answers 503 and the log says what was found.
  The others are served. Make a copy of it before you repair anything.
- **Repositories of other programs**: only repositories that this server made are opened, which
  `.avcs-server.json` next to `.avcs` tells. Do not write that file yourself, and do not let the
  Node server write to these directories.

## Repair a damaged pack

The log names what is damaged: an object, or an index `pack-<n>.idx`. A pack that is cut off or
missing can also show as `cleaning up failed`. The other repositories go on.

1. Stop the server. Copy the whole directory `<data>/<org>/<repo>` to another disk, and work on the
   original only.
2. If there is a backup of `.avcs/packs/pack-<n>.pack` and `.idx`, put **both** files back, from the same
   backup. A pack never changes once it is written, so an old backup is as good as a new one. Start
   the server. If it serves the repository, you are done.
3. Without a backup, build the repository anew, in a second server that nobody else can reach. The
   damaged one can stay where it is meanwhile: it answers 503, and the others are served.
   1. Start another server with the same root keys, an empty `AVCS_SERVER_DATA` on the same disk,
      `HOST=127.0.0.1` and another `PORT`, on a machine where only operators can log in. Put no proxy in
      front of it. `AVCS_SERVER_READ=members` is no substitute, as members could still write.
   2. Collect the objects from the clones of members, and keep only those whose oid the old
      `.avcs/objlog` names. Do not take in others: until the last step, revoked keys count.
   3. Let the root send them to the same `<org>/<repo>`, in this order, each step complete before the
      next:
      1. the memberships **without** `revokedAt`,
      2. everything else but redactions,
      3. the redactions, at most 128 in a request. The answers must not list any in
         `unappliedRedactions`,
      4. **last, the revocations**: the memberships with `revokedAt`. What a member made before
         their key was revoked would be refused after this.

      Every signature is checked again on the way. A batch answers 200 even if it refuses some objects,
      so look at the `status` of each. Send the names landed by `POST /landed` again, too.
4. Compare before anybody else can reach it. `/have` of the new repository has to contain every oid that
   the old `.avcs/objlog` names, apart from those that nobody has any more. Look at the `membership_` and
   `redaction_` ones first: **a missing revocation makes a revoked key count again**, and a missing
   redaction brings back what was redacted. Do not go on until all revocations are there.
5. Stop both servers. Move the damaged `<data>/<org>/<repo>` out of the data directory, move the new one
   to its place, and start the server.

Do not delete or edit single files in `.avcs/packs`. Without its index a pack is not read at all, and
nothing would tell what is missing.

## Develop

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

CI also runs the avcs conformance suite; [`tests/conformance.ts`](./tests/conformance.ts) prepares it.
