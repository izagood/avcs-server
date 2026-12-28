# avcs-server

[![CI](https://github.com/izagood/avcs-server/actions/workflows/ci.yml/badge.svg)](https://github.com/izagood/avcs-server/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

A self-hostable, multi-repo server for the **[avcs](https://github.com/izagood/avcs)** protocol.

The avcs **conformance suite is the definition of done** here: a protocol level is "supported"
exactly when the suite passes against a running instance. CI runs it on every commit, so the
green badge above *is* the compatibility claim.

## Quick start

Each [release](https://github.com/izagood/avcs-server/releases) from 0.8.0 on has an executable for
macOS on Apple silicon and for Linux on x86_64 and arm64 (glibc 2.28 or newer). Download it, check it,
and unpack it only if the checksum is right:

```bash
target=x86_64-unknown-linux-gnu   # or aarch64-unknown-linux-gnu, aarch64-apple-darwin
url=https://github.com/izagood/avcs-server/releases/latest/download
curl -fsSL --remote-name-all "$url/avcs-server-$target.tar.gz" "$url/SHA256SUMS" &&
  grep " avcs-server-$target.tar.gz\$" SHA256SUMS | shasum -a 256 -c - &&
  tar -xzf "avcs-server-$target.tar.gz" avcs-server
```

It needs the public key of a root to start. `avcs root new` makes one:

```bash
avcs root new root.pem                               # writes root.pem and root.pem.pub
AVCS_SERVER_ROOT_KEYS=./root.pem.pub ./avcs-server   # http://127.0.0.1:8420, data in ./data
```

A repo lives at `/<org>/<repo>`. The first write to a new one has to come from a root. The avcs README
shows [how to set up a repo and its members](https://github.com/izagood/avcs#run-a-server-avcs-server),
and the [README of the server](./crates/avcs-server/README.md#run) has all settings.

To upgrade, stop the server, replace the file and start it again.

## Protocol support

Every level below is verified by the avcs conformance suite in CI, with zero skips. Extensions
sit outside the cumulative level ladder (avcs docs/26 §11) — they are measured only when
advertised and never change a level's result.

| Level | Endpoints | Status |
|---|---|---|
| `core` | `GET /have` · `GET /objects/:oid` · `POST /objects` | ✅ conformance-verified |
| `sync` | `GET /sync` (incremental cursor) · `POST /objects/batch` · `POST /objects/fetch` | ✅ conformance-verified |
| `governance` | `GET /refs` · `POST /finalize` (head CAS) | ✅ conformance-verified |
| `queue` | `POST /integrate` · `GET /integrations/:ticketId` · `GET /events` (long-poll) | ✅ conformance-verified |
| `reduced` (extension) | `GET /reduced` · `GET /reduced/blob/:oid` — derived state for clients that do not replicate | ✅ conformance-verified |

`GET /version` advertises the capabilities actually composed in, and `GET /healthz` answers
outside any repo prefix. To re-run the suite against your own instance, from a checkout of the
[avcs](https://github.com/izagood/avcs) repo:

```bash
npm run reference   # once
AVCS_CONFORMANCE_URL=http://localhost:8420/acme/web npm run conformance
```

`finalize`, `integrate` and `/reduced` are computed by the crates of the avcs repository, the same ones that
the `avcs` client uses, so a client that does not replicate — a web UI, a bot, another language — reads what
a replica would compute. The answer of `/reduced` is not an authority: replicas prefer their own reduce.
`ETag` / `If-None-Match` make polling free.

## The Node server

The first version was in TypeScript, with an engine and SPI seams to embed (`@izagood/avcs-server`). It is not
developed any more. Its last commit in this repository is
[`1460aaf0`](https://github.com/izagood/avcs-server/tree/1460aaf005fd4ce90d9482d5025d4ec9d31478dc).

## What this is (and is not)

`avcs-server` is the deployable middle of the avcs world: deliberately less than a hosted product — no
web UI, no SSO, no CI/CD orchestration, no billing. It stores objects and answers the protocol
([26 — Server protocol](https://github.com/izagood/avcs/blob/main/docs/26-hub-protocol.md),
[24 — Canonical interop](https://github.com/izagood/avcs/blob/main/docs/24-canonical-interop.md)).

Object identity, the canonicalization gate and durability come from the crates of the avcs repository. This
one adds multi-repo routing, members, limits and the HTTP surface.

## Development

```bash
git clone https://github.com/izagood/avcs-server.git && cd avcs-server
cargo test --locked
```

How to run the comparison with the Node server is in the
[README of the server](./crates/avcs-server/README.md#develop).

Commits follow [Conventional Commits](https://www.conventionalcommits.org/). Issues and PRs are welcome at
[izagood/avcs-server](https://github.com/izagood/avcs-server/issues); protocol questions belong
in the [avcs](https://github.com/izagood/avcs) repo.

## License

Apache-2.0
