// Data directories that the reference implementation wrote, for a Rust server to take over.
//
//   node --experimental-strip-types adopt.ts <avcs-server program>
//
// Each has the same objects in another form: loose or packed, CBOR or the older JSON.
import assert from "node:assert/strict";
import { type ChildProcess, execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Repo, buildAuthHeader, generateKeypair, pullFromHub, pushToHub } from "@izagood/avcs";

const program = process.argv[2];
assert(program, "the program is required");
const home = await mkdtemp(join(tmpdir(), "avcs-adopt-"));
process.env.AVCS_CONFIG_HOME = join(home, "config");
const data = join(home, "data");
const port = 20000 + Math.floor(Math.random() * 20000);
const [root, member, admin, gone] = [0, 1, 2, 3].map(() => generateKeypair());
await writeFile(join(home, "root.pem"), root!.publicKey);
const env = {
  ...process.env,
  AVCS_SERVER_DATA: data,
  AVCS_SERVER_ROOT_KEYS: join(home, "root.pem"),
  PORT: String(port),
};
const rootKey = { keyId: "root", privateKey: root!.privateKey };
const actor = { kind: "human" as const, id: "human:a" };
const signWith = { keyId: actor.id, privateKey: member!.privateKey };

/** Write each loose object as JSON, as older versions did. */
async function toJson(repo: Repo, dir: string): Promise<void> {
  const objects = join(dir, ".avcs/objects");
  for (const shard of await readdir(objects)) {
    for (const file of await readdir(join(objects, shard))) {
      const oid = file.slice(0, -".json".length);
      await writeFile(join(objects, shard, file), JSON.stringify(await repo.store.get(oid)));
    }
  }
}

async function make(name: string, json: boolean, pack: boolean) {
  const dir = join(data, name);
  const repo = await Repo.init(dir);
  for (const [id, keys, role] of [[actor.id, member, "maintainer"], ["human:c", admin, "admin"], ["human:g", gone, "admin"]] as const)
    await repo.registerMembership({ actorId: id, publicKey: keys!.publicKey, role, root: rootKey });
  const intent = await repo.createIntent({ title: "t", owner: actor.id });
  const session = await repo.startSession({ intentOid: intent, actor });
  const write = (path: string, content: string, signer?: typeof signWith) =>
    repo.proposeFileWrite({ sessionOid: session, intentOid: intent, actor, signWith: signer, path, content, declaredPurpose: "p" });
  const old = await write("old.txt", "old\n");
  const op = await write("a.txt", "a\n", signWith);
  const secret = await repo.store.put({ type: "blob", data: Buffer.from("secret").toString("base64"), encoding: "base64" } as never);
  await repo.redact(secret, "r", "human:c", { keyId: "human:c", privateKey: admin!.privateKey });
  // One that was stored and not applied yet.
  const other = await repo.store.put({ type: "blob", data: Buffer.from("other").toString("base64"), encoding: "base64" } as never);
  const applied = (await repo.store.collect("redaction"))[0] as unknown as Record<string, unknown>;
  const { signObject } = await signer();
  await repo.store.put(signObject({ ...applied, oid: undefined, sig: undefined, blobOid: other }, "human:c", admin!.privateKey) as never);
  // The key of human:g is revoked, by a root.
  const m = (await repo.membershipOf("human:g")) as unknown as Record<string, unknown>;
  const ended = await repo.store.put(signObject({ ...m, oid: undefined, sig: undefined, revokedAt: new Date().toISOString() }, "root", root!.privateKey) as never);
  if (json) await toJson(repo, dir);
  const { sig } = (await repo.store.get(op)) as unknown as { sig: { sig: string } };
  if (pack) {
    await repo.store.pack();
    // Another pack, with copies that nobody vouches for.
    for (const oid of [op, ended]) {
      const copy = (await repo.store.get(oid)) as unknown as Record<string, unknown>;
      await repo.store.overwriteAt(oid, { ...copy, sig: { keyId: "x", alg: "ed25519", sig: "x" } } as never);
    }
    await repo.store.pack();
    const other = (await (await Repo.open(dir)).store.get(op)) as unknown as { sig: { sig: string } };
    assert.equal(other.sig.sig, "x");
  }
  return { name, op, sig: sig.sig, old, secret, other, oids: (await repo.store.listOids()).sort() };
}

async function signer() {
  const { computeOid, signMessage } = (await import("@izagood/avcs")) as unknown as {
    computeOid(type: string, o: unknown): string;
    signMessage(privateKey: string, message: string): string;
  };
  const signObject = (o: Record<string, unknown>, keyId: string, privateKey: string) => {
    const body = JSON.parse(JSON.stringify(o)) as Record<string, unknown>;
    const sig = signMessage(privateKey, computeOid(String(body.type), body));
    return { ...body, sig: { keyId, alg: "ed25519", sig } };
  };
  return { signObject };
}

/** One whose members got other keys and roles, and what the root says about them. */
async function makeChanged(name: string, json: boolean, pack: boolean) {
  const dir = join(data, name);
  const repo = await Repo.init(dir);
  const [old, now, lowered, again, ended] = [0, 1, 2, 3, 4].map(() => generateKeypair());
  const enlist = (actorId: string, keys: typeof old, role: "admin" | "reader") =>
    repo.registerMembership({ actorId, publicKey: keys!.publicKey, role, root: rootKey });
  const first = [await enlist("human:o", old, "admin"), await enlist("human:l", lowered, "admin"), await enlist("human:e", ended, "admin")];
  const get = async (oid: string) => (await repo.store.get(oid)) as unknown as Record<string, unknown>;
  const { signObject } = await signer();
  const ends = await Promise.all(first.map(async (oid) =>
    signObject({ ...(await get(oid)), oid: undefined, sig: undefined, revokedAt: new Date().toISOString() }, "root", root!.privateKey)));
  await enlist("human:o", now, "admin");
  await enlist("human:l", lowered, "reader");
  await repo.revokeMembership("human:e", "human:o");
  const revoked = (await repo.store.getRef("member:human:e"))!;
  const { sig: _, ...enlisted } = await get((await repo.store.getRef("member:human:l"))!);
  const more = signObject({ ...enlisted, oid: undefined, publicKey: again!.publicKey }, "root", root!.privateKey);
  const blob = await repo.store.put({ type: "blob", data: Buffer.from("kept").toString("base64"), encoding: "base64" } as never);
  const red = { type: "redaction", blobOid: blob, sha256: "", length: 4, reason: "r", by: "human:l", createdAt: new Date().toISOString() };
  await repo.store.put(signObject(red, "human:l", lowered!.privateKey) as never);
  if (json) await toJson(repo, dir);
  if (pack) await repo.store.pack();
  const decisions = join(home, `${name.replace("/", "-")}.json`);
  await writeFile(decisions, JSON.stringify({ store: [...ends, more] }));
  const open = [first[0]!, first[1]!, revoked];
  const keys = [["human:o", old, 401], ["human:o", now, 200], ["human:l", lowered, 401], ["human:l", again, 403], ["human:e", ended, 401]] as const;
  return { name, dir, open, blob, decisions, keys };
}

/** Who may do what, by the reference implementation. */
async function known(dir: string) {
  const repo = await Repo.open(dir);
  return Promise.all(["human:o", "human:l", "human:e"].map((id) => repo.membershipOf(id)));
}

const url = (name: string) => `http://127.0.0.1:${port}/${name}`;
async function get(name: string, path: string): Promise<{ status: number; body: any }> {
  const r = await fetch(`${url(name)}${path}`);
  return { status: r.status, body: await r.json() };
}
async function serve(): Promise<ChildProcess> {
  const child = spawn(program!, { env, stdio: "ignore" });
  for (let n = 0; n < 300; n++) {
    if (await fetch(`http://127.0.0.1:${port}/healthz`).then((r) => r.ok, () => false)) return child;
    await new Promise((done) => setTimeout(done, 100));
  }
  throw new Error("the server does not answer");
}
const end = (child: ChildProcess) => new Promise((done) => { child.once("exit", done); child.kill(); });

const made = [];
for (const [json, pack] of [[false, false], [false, true], [true, false], [true, true]] as const)
  made.push(await make(`acme/${json ? "json" : "cbor"}-${pack ? "packed" : "loose"}`, json, pack));

let server = await serve();
for (const { name } of made) assert.equal((await get(name, "/have")).status, 503, name);
await end(server);
execFileSync(program, ["adopt", ...made.map((m) => m.name)], { env, stdio: "inherit" });

const changed = [];
for (const [json, pack] of [[false, false], [false, true], [true, false], [true, true]] as const)
  changed.push(await makeChanged(`acme/changed-${json ? "json" : "cbor"}-${pack ? "packed" : "loose"}`, json, pack));
for (const { name, dir, open, decisions } of changed) {
  const before = await known(dir);
  const { status, stderr } = spawnSync(program, ["adopt", name], { env, encoding: "utf8" });
  assert.notEqual(status, 0, name);
  assert.deepEqual([...new Set(stderr.match(/membership_[0-9a-f]+/g))].sort(), [...open].sort(), stderr);
  assert.deepEqual(await known(dir), before, name);
  execFileSync(program, ["adopt", "--decisions", decisions, name], { env, stdio: "inherit" });
}

const post = (name: string, keyId: string, privateKey: string, body: string) =>
  fetch(`${url(name)}/objects`, {
    method: "POST", body,
    headers: { authorization: buildAuthHeader({ keyId, privateKey, method: "POST", path: "/objects", body, scope: `/${name}` }) },
  });

server = await serve();
try {
  for (const { name, blob, keys } of changed) {
    for (const [who, key, status] of keys) {
      const body = JSON.stringify({ type: "intent", title: who, owner: who, status: "open" });
      assert.equal((await post(name, who, key!.privateKey, body)).status, status, `${name} ${who}`);
    }
    assert.equal((await get(name, `/objects/${blob}`)).body.redacted, undefined, name);
  }
  for (const { name, op, sig, old, secret, other, oids } of made) {
    assert.deepEqual((await get(name, "/have")).body.sort(), oids, name);
    for (const blob of [secret, other]) {
      const { body } = await get(name, `/objects/${blob}`);
      assert.equal(body.redacted, true, name);
      assert(!Buffer.from(body.data, "base64").toString().match(/secret|other/), name);
    }
    assert.equal((await get(name, `/objects/${old}`)).body.sig, undefined, name);
    assert.equal((await get(name, `/objects/${op}`)).body.sig.sig, sig, name);
    // A key that is revoked writes nothing.
    const body = JSON.stringify({ type: "intent", title: "x", owner: "human:g", status: "open" });
    assert.equal((await post(name, "human:g", gone!.privateKey, body)).status, 401, name);

    // The reference client clones it, adds to it and pushes: what is there is not sent again.
    const work = join(home, "work", name);
    const clone = await Repo.init(work);
    await pullFromHub(work, url(name), signWith);
    assert((await clone.store.has(old)), name);
    const before = (await get(name, "/have")).body.length;
    const intent = await clone.createIntent({ title: "more", owner: actor.id });
    const session = await clone.startSession({ intentOid: intent, actor });
    await clone.proposeFileWrite({ sessionOid: session, intentOid: intent, actor, signWith, path: "b.txt", content: "b\n", declaredPurpose: "p" });
    const { pushed, rejected } = await pushToHub(work, url(name), signWith);
    assert(pushed > 0, name);
    const there = new Set((await get(name, "/have")).body);
    const left = (await clone.store.listOids()).filter((oid) => !there.has(oid));
    // Only an admin may send the policy that each clone makes for itself.
    assert(left.length === rejected && left.every((oid) => oid.startsWith("policy_")), `${name}: ${left}`);
    assert.equal((await get(name, "/have")).body.length, before + pushed, name);
  }
  console.log(`${made.length + changed.length} repositories taken over, read and written`);
} finally {
  await end(server);
  await rm(home, { recursive: true, force: true });
}
