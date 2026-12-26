// The same objects on a Rust server and on the reference server: `/reduced` has to say the same.
//
//   node --experimental-strip-types reduced.ts <avcs-server program>
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  Repo, buildAuthHeader, computeOid, generateKeypair, hubReduced, hubReducedBlob, pushToHub, signMessage,
} from "@izagood/avcs";
import { startAvcsServer } from "../../../src/server.ts";

const program = process.argv[2];
assert(program, "the program is required");
const home = await mkdtemp(join(tmpdir(), "avcs-reduced-"));
process.env.AVCS_CONFIG_HOME = join(home, "config");
const [root, one, two] = [0, 1, 2].map(() => generateKeypair());
await writeFile(join(home, "root.pem"), root!.publicKey);
const rootKey = { keyId: "root", privateKey: root!.privateKey };
const people = [[one, "human:a", "maintainer"], [two, "human:b", "proposer"]] as const;
const [a, b] = people.map(([key, id]) => ({
  actor: { kind: "human" as const, id }, signWith: { keyId: id, privateKey: key!.privateKey },
}));

const name = "acme/web";
const data = join(home, "rust");
const port = 20000 + Math.floor(Math.random() * 20000);
const rust = `http://127.0.0.1:${port}/${name}`;
async function serve(): Promise<ChildProcess> {
  const env = { ...process.env, AVCS_SERVER_DATA: data, AVCS_SERVER_ROOT_KEYS: join(home, "root.pem"), PORT: String(port) };
  const child = spawn(program!, { env, stdio: "ignore" });
  for (let n = 0; n < 300; n++) {
    if (await fetch(`http://127.0.0.1:${port}/healthz`).then((r) => r.ok, () => false)) return child;
    await new Promise((done) => setTimeout(done, 100));
  }
  throw new Error("the server does not answer");
}
const end = (child: ChildProcess) => new Promise((done) => { child.once("exit", done); child.kill(); });

let server = await serve();
const reference = await startAvcsServer({ dataDir: join(home, "ts"), port: 0 });
const both = [rust, `${reference.url}/${name}`] as const;

const work = join(home, "work");
const repo = await Repo.init(work);
for (const [key, actorId, role] of people) {
  const oid = await repo.registerMembership({ actorId, publicKey: key!.publicKey, role, root: rootKey });
  const body = JSON.stringify(await repo.store.get(oid));
  const authorization = buildAuthHeader({ ...rootKey, method: "POST", path: "/objects", body, scope: `/${name}` });
  assert.equal((await fetch(`${rust}/objects`, { method: "POST", headers: { authorization }, body })).status, 200);
}
const intentOid = await repo.createIntent({ title: "t", owner: "human:a" });
const sessionOid = await repo.startSession({ intentOid, actor: a!.actor });
const base = { sessionOid, intentOid, declaredPurpose: "p" };

type Json = Record<string, any>;
async function ask(path: string, headers: Record<string, string> = {}) {
  const [r, t] = await Promise.all(both.map((url) => fetch(`${url}${path}`, { headers })));
  assert.equal(r!.status, t!.status, path);
  assert.equal(r!.headers.get("content-type")?.split(";")[0], t!.headers.get("content-type")?.split(";")[0] , path);
  const [body, other] = await Promise.all([r!, t!].map(async (x) => JSON.parse((await x.text()) || "null") as Json));
  return { status: r!.status, etags: [r!, t!].map((x) => x.headers.get("etag")!), body: body!, other: other! };
}

/** Push everything to both, and compare what they make of it. */
async function same(what: string): Promise<Json> {
  for (const url of both) await pushToHub(work, url, a!.signWith);
  const { status, body, other } = await ask("/reduced?view=main");
  assert.equal(status, 200, what);
  // A position in the log of each server, and the version of the merge that each has.
  const own = { cursor: 0, materializer: "" };
  for (const x of [body, other]) for (const k of ["cursor", "materializer"] as const) assert.equal(typeof x[k], typeof own[k]);
  assert.deepEqual({ ...body, ...own }, { ...other, ...own }, what);
  assert.equal(body.treeHash, (await repo.materialize("main")).treeHash, what);
  console.log(`${what}: ${Object.keys(body.statuses).length} operations, ${Object.keys(body.tree).length} files, ` +
    `${body.synth.length} merged, ${body.conflicts.length} + ${body.fileConflicts.length} conflicts`);
  return body;
}

try {
  await same("nothing");
  const text = "one\ntwo\nthree\nfour\nfive\n";
  const file = (path: string, content: string, by = a!, causalDeps: string[] = []) =>
    repo.proposeFileWrite({ ...base, ...by, path, content, causalDeps });
  const edit = (path: string, newText: string, by = a!, causalDeps: string[] = []) =>
    repo.proposeEdit({ ...base, ...by, path, baseText: text, newText, causalDeps });
  const merged = await file("merged.txt", text);
  const clash = await file("clash.txt", text);
  await file("dir/안녕 \u{1F600}.txt", "x\n");
  await same("files");

  await edit("merged.txt", text.replace("one", "ONE"), a, [merged]);
  await edit("merged.txt", text.replace("five", "FIVE"), b, [merged]);
  const state = await same("edits that fit together");
  const oid = state.tree["merged.txt"];
  assert.deepEqual(state.synth, [oid]);

  const { etags } = await ask("/reduced");
  for (const [i, url] of both.entries()) {
    const etag = etags[i]!;
    const again = await fetch(`${url}/reduced`, { headers: { "if-none-match": etag } });
    assert.deepEqual([again.status, again.headers.get("etag"), await again.text()], [304, etag, ""]);
    const signer = a!.signWith;
    assert.equal((await hubReduced(url, "main", { signer, etag }))?.status, "unchanged");
    const blob = await hubReducedBlob(url, "main", oid, { signer, etag });
    assert(blob?.status === "ok");
    assert.equal(Buffer.from(blob.bytes).toString(), "ONE\ntwo\nthree\nfour\nFIVE\n");
    assert.equal((await hubReducedBlob(url, "main", oid, { signer, etag: '"x"' }))?.status, "stale");
  }
  // An edit that meets no other: its content is stored, and has another name in the tree.
  const single = await file("single.txt", text);
  await edit("single.txt", text.replace("two", "TWO"), a, [single]);
  const alone = await same("an edit that meets no other");
  const left = alone.tree["single.txt"];
  assert(alone.synth.includes(left));
  const content = await ask(`/reduced/blob/${left}`);
  assert.equal(content.status, 200);
  assert.deepEqual(content.body, content.other);
  assert.equal(Buffer.from(content.body.data, "base64").toString(), text.replace("two", "TWO"));

  const blobs: [string, number][] = [
    [`/reduced/blob/${oid}`, 200], [`/reduced/blob/${state.tree["clash.txt"]}?view=main`, 404],
    ["/reduced/blob/x", 404], [`/reduced/blob/${oid}?view=none`, 404], ["/reduced?view=none", 404], ["/reduced?view=", 404],
  ];
  for (const [path, status] of blobs) {
    const answer = await ask(path);
    assert.equal(answer.status, status, path);
    assert.deepEqual(answer.body, answer.other, path);
  }

  await edit("clash.txt", text.replace("three", "3"), a, [clash]);
  await edit("clash.txt", text.replace("three", "III"), b, [clash]);
  await same("edits that overlap");
  const [x, y] = [await file("both.txt", "a\n"), await file("both.txt", "b\n", b)];
  const { conflicts, statuses } = await same("writes to one path");
  assert(conflicts.length + Object.values(statuses).filter((s) => s !== "accepted").length > 0);
  await repo.attachEvidence({
    forOps: [y], kind: "unit_test", result: "pass", producedBy: a!.actor, signWith: a!.signWith,
  } as never);
  await same("evidence");
  const conflictId = conflicts[0]?.id ?? `conflict_${"0".repeat(24)}`;
  await repo.recordDecision({
    conflictId, chosenOps: [y], rejectedOps: [x], reason: "r", decidedBy: a!.actor, signWith: a!.signWith,
  });
  await same("a decision");

  // A client reads an answer that tells more than the reference has.
  await end(server);
  const known = (await repo.store.get(x)) as unknown as Json;
  const { sig: _, oid: __, ...op } = { ...known, body: { ...known.body, kind: "later" } } as Json;
  const later = computeOid("operation", op);
  const sig = { keyId: "human:a", alg: "ed25519", sig: signMessage(one!.privateKey, later) };
  const { store } = await Repo.open(join(data, name));
  await store.put({ ...op, sig } as never);
  const { sig: ___, oid: ____, ...plain } = known;
  const waits = { ...plain, causalDeps: [`operation_${"0".repeat(32)}`] } as Json;
  const waiting = computeOid("operation", waits);
  await store.put({ ...waits, sig: { ...sig, sig: signMessage(one!.privateKey, waiting) } } as never);
  server = await serve();
  const told = await hubReduced(rust, "main", { signer: a!.signWith });
  assert(told?.status === "ok");
  const body = told.body as unknown as Json;
  assert.deepEqual(body.unknownOperations, { count: 1, first: [{ oid: later, kind: "later" }] });
  assert.deepEqual(body.pendingOperations, { count: 1, first: [waiting] });
  assert.equal(body.treeHash, (await repo.materialize("main")).treeHash);
  console.log("ok");
} finally {
  await end(server);
  await reference.close();
  await rm(home, { recursive: true, force: true });
}
