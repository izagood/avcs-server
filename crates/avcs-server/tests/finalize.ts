// The same requests to a Rust server and to the reference server: `/finalize` has to do the same.
//
//   node --experimental-strip-types finalize.ts <avcs-server program>
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Repo, buildAuthHeader, finalizeOnHub, generateKeypair, pushToHub } from "@izagood/avcs";
import { startAvcsServer } from "../../../src/server.ts";

const program = process.argv[2];
assert(program, "the program is required");
const home = await mkdtemp(join(tmpdir(), "avcs-finalize-"));
process.env.AVCS_CONFIG_HOME = join(home, "config");
const [root, key] = [generateKeypair(), generateKeypair()];
await writeFile(join(home, "root.pem"), root.publicKey);
const rootKey = { keyId: "root", privateKey: root.privateKey };
const actor = { kind: "human" as const, id: "human:a" };
const signWith = { keyId: actor.id, privateKey: key.privateKey };

const name = "acme/web";
const port = 20000 + Math.floor(Math.random() * 20000);
const env = { ...process.env, AVCS_SERVER_DATA: join(home, "rust"), AVCS_SERVER_ROOT_KEYS: join(home, "root.pem"), PORT: String(port) };
const server: ChildProcess = spawn(program, { env, stdio: "ignore" });
const reference = await startAvcsServer({ dataDir: join(home, "ts"), port: 0 });
const rust = `http://127.0.0.1:${port}/${name}`;
const both = [rust, `${reference.url}/${name}`];

try {
  for (let n = 0; ; n++) {
    if (await fetch(`http://127.0.0.1:${port}/healthz`).then((r) => r.ok, () => false)) break;
    assert(n < 300, "the server does not answer");
    await new Promise((done) => setTimeout(done, 100));
  }
  const work = join(home, "work");
  const repo = await Repo.init(work);
  const oid = await repo.registerMembership({ actorId: actor.id, publicKey: key.publicKey, role: "maintainer", root: rootKey });
  const body = JSON.stringify(await repo.store.get(oid));
  const authorization = buildAuthHeader({ ...rootKey, method: "POST", path: "/objects", body, scope: `/${name}` });
  assert.equal((await fetch(`${rust}/objects`, { method: "POST", headers: { authorization }, body })).status, 200);
  const intentOid = await repo.createIntent({ title: "t", owner: actor.id });
  const sessionOid = await repo.startSession({ intentOid, actor });

  const checkpoint = async (path: string) => {
    await repo.proposeFileWrite({ sessionOid, intentOid, actor, signWith, path, content: `${path}\n`, declaredPurpose: "p" });
    const made = await repo.createCheckpoint("main", path);
    for (const url of both) await pushToHub(work, url, signWith);
    return made;
  };
  /** Ask both, with the reference client. */
  const finalize = async (newCheckpoint: string, parentHead: string | null) => {
    const ask = (url: string) => finalizeOnHub(url, { view: "main", newCheckpoint, parentHead, by: actor.id, signWith });
    const [r, t] = await Promise.all(both.map(ask));
    assert.equal(r!.status, t!.status);
    assert.equal(r!.finalized, t!.finalized);
    assert.equal(r!.head, t!.head);
    assert.equal(typeof r!.reason, typeof t!.reason);
    const heads = both.map(async (url) => ((await (await fetch(`${url}/refs`)).json()) as any).refs["head:main"]);
    const [head, other] = await Promise.all(heads);
    assert.equal(head, other);
    return { ...r!, now: head as string };
  };

  const one = await checkpoint("a.txt");
  const first = await finalize(one, null);
  assert.deepEqual([first.status, first.finalized, first.head, first.now], [200, true, one, one]);
  const two = await checkpoint("b.txt");
  for (const parent of [null, two]) {
    const late = await finalize(two, parent);
    assert.deepEqual([late.status, late.finalized, late.now], [409, false, one]);
    assert.match(late.reason!, /head moved/);
  }
  assert.equal((await finalize(two, one)).now, two);
  for (const raw of ["{", "{}", '{"view":"main"}']) {
    const statuses = both.map(async (url) => {
      const authorization = buildAuthHeader({ ...signWith, method: "POST", path: "/finalize", body: raw, scope: `/${name}` });
      return (await fetch(`${url}/finalize`, { method: "POST", headers: { authorization }, body: raw })).status;
    });
    assert.deepEqual(await Promise.all(statuses), [400, 400], raw);
  }
  console.log("ok");
} finally {
  const ended = new Promise((done) => server.once("exit", done));
  server.kill();
  await ended;
  await reference.close();
  await rm(home, { recursive: true, force: true });
}
