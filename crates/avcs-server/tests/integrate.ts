// The same requests to a Rust server and to the reference server: `/integrate` and `/integrations`
// have to do the same.
//
//   node --experimental-strip-types integrate.ts <avcs-server program>
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Repo, buildAuthHeader, generateKeypair, signMessage } from "@izagood/avcs";
import { startAvcsServer } from "../../../src/server.ts";

const program = process.argv[2];
assert(program, "the program is required");
const home = await mkdtemp(join(tmpdir(), "avcs-integrate-"));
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
const ended = new Promise((done) => server.once("exit", done));
const reference = await startAvcsServer({ dataDir: join(home, "ts"), port: 0 });
const rust = `http://127.0.0.1:${port}/${name}`;
const both = [rust, `${reference.url}/${name}`];

try {
  for (let n = 0; ; n++) {
    if (await fetch(`http://127.0.0.1:${port}/healthz`).then((r) => r.ok, () => false)) break;
    assert(n < 300, "the server does not answer");
    await new Promise((done) => setTimeout(done, 100));
  }
  // Each member works in a directory of their own, and nobody pulls: what they make is apart.
  const work = async (dir: string) => {
    const repo = await Repo.init(join(home, dir));
    const oid = await repo.registerMembership({ actorId: actor.id, publicKey: key.publicKey, role: "maintainer", root: rootKey });
    const intentOid = await repo.createIntent({ title: "t", owner: actor.id });
    const sessionOid = await repo.startSession({ intentOid, actor });
    const checkpoint = async (path: string, content = `${path}\n`) => {
      await repo.proposeFileWrite({ sessionOid, intentOid, actor, signWith, path, content, declaredPurpose: "p" });
      return repo.createCheckpoint("main", path);
    };
    return { repo, oid, checkpoint };
  };
  const [one, two, three] = [await work("one"), await work("two"), await work("three")];
  const body = JSON.stringify(await one.repo.store.get(one.oid));
  const authorization = buildAuthHeader({ ...rootKey, method: "POST", path: "/objects", body, scope: `/${name}` });
  assert.equal((await fetch(`${rust}/objects`, { method: "POST", headers: { authorization }, body })).status, 200);

  const get = async (url: string, path: string) => {
    const r = await fetch(`${url}${path}`);
    return { status: r.status, body: (await r.json()) as any };
  };
  const fields = (o: object) => Object.keys(o).sort();
  /** Ask both, with the reference client. */
  const integrate = async (repo: Repo, checkpoint: string, ticketId?: string) => {
    const ask = (url: string) => repo.integrateHub(url, { view: "main", checkpoint, by: actor.id, signWith, ...(ticketId ? { ticketId } : {}) });
    const [r, t] = [await ask(both[0]!), await ask(both[1]!)] as any[];
    assert.deepEqual([r.status, r.verdict], [t.status, t.verdict], JSON.stringify([r, t]));
    const tell = async (url: string) => {
      const head = (await get(url, "/refs")).body.refs["head:main"];
      const { treeHash, headOps } = (await get(url, `/objects/${head}`)).body;
      return { head, treeHash, headOps: [...headOps].sort() };
    };
    const [now, other] = [await tell(both[0]!), await tell(both[1]!)];
    assert.deepEqual([now.treeHash, now.headOps], [other.treeHash, other.headOps]);
    return { r, t, now };
  };

  const a = await one.checkpoint("a.txt");
  const first = await integrate(one.repo, a);
  assert.deepEqual([first.r.status, first.r.verdict, first.r.head], [200, "advanced", a]);
  assert.deepEqual([first.now.head, first.t.head], [a, a]);
  assert.deepEqual(fields(first.r), fields(first.t));

  // Beside the head.
  const b = await two.checkpoint("b.txt");
  const second = await integrate(two.repo, b, "t-2");
  assert.deepEqual([second.r.status, second.now.head, second.now.headOps.length], [200, second.r.head, 2]);
  assert.notEqual(second.r.head, b);
  // Again it is the same answer.
  const again = await integrate(two.repo, b, "t-2");
  assert.deepEqual([again.r, again.t], [second.r, second.t]);
  const [ticket, expected] = [await get(both[0]!, "/integrations/t-2?view=main"), await get(both[1]!, "/integrations/t-2?view=main")];
  assert.deepEqual([ticket.status, expected.status], [200, 200]);
  assert.deepEqual(fields(ticket.body), fields(expected.body));
  for (const field of ["type", "view", "ticketId", "submittedCheckpoint", "verdict", "by", "evidenceBinding", "baseHead"]) {
    assert.deepEqual(ticket.body[field], expected.body[field], field);
  }
  for (const path of ["/integrations/none", "/integrations/none?view=x", "/integrations/t%2D2?view=x"]) {
    assert.deepEqual(await get(both[0]!, path), await get(both[1]!, path));
  }

  // What contradicts the head.
  const c = await three.checkpoint("a.txt", "other\n");
  const third = await integrate(three.repo, c);
  assert.deepEqual([third.r.status, third.r.verdict], [409, "conflict"]);
  assert.deepEqual(fields(third.r), fields(third.t));
  const packet = (r: any) => r.packet.conflicts.map((x: any) => ({ key: x.key, options: x.options.map((o: any) => [o.op, o.actor, o.purpose]).sort(), prior: x.priorDecisions }));
  assert.deepEqual(packet(third.r), packet(third.t));
  assert.equal(third.now.head, second.r.head);

  const send = async (url: string, raw: string) => {
    const authorization = buildAuthHeader({ ...signWith, method: "POST", path: "/integrate", body: raw, scope: `/${name}` });
    const r = await fetch(`${url}/integrate`, { method: "POST", headers: { authorization }, body: raw });
    return { status: r.status, body: (await r.json()) as any };
  };
  for (const raw of ["{", "{}", '{"view":"main"}']) {
    const [r, t] = await Promise.all(both.map((url) => send(url, raw)));
    assert.deepEqual([r!.status, t!.status], [400, 400], raw);
  }
  const absent = `checkpoint_${"0".repeat(32)}`;
  const sig = { keyId: actor.id, alg: "ed25519", sig: signMessage(key.privateKey, `integrate:main:${absent}:`) };
  for (const answer of await Promise.all(both.map((url) => send(url, JSON.stringify({ view: "main", checkpoint: absent, by: actor.id, sig }))))) {
    assert.deepEqual([answer.status, answer.body.verdict, typeof answer.body.reason], [422, "rejected", "string"]);
  }

  // Here the two differ: the signature counts, and a ticket is for one checkpoint.
  const unsigned = JSON.stringify({ view: "main", checkpoint: b, by: actor.id, ticketId: "t-2" });
  const [r, t] = await Promise.all(both.map((url) => send(url, unsigned)));
  assert.deepEqual([t!.status, r!.status, r!.body.verdict, r!.body.code], [200, 422, "rejected", "role"]);
  const reused = await Promise.all(both.map((url) => one.repo.integrateHub(url, { view: "main", checkpoint: a, by: actor.id, signWith, ticketId: "t-2" }))) as any[];
  assert.deepEqual([reused[1].status, reused[0].status, reused[0].code], [200, 422, "ticket_used"]);
  console.log("ok");
} finally {
  server.kill();
  await ended;
  await reference.close();
  await rm(home, { recursive: true, force: true });
}
