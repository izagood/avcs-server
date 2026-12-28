// Prepares a running Rust server for the avcs conformance suite, with the reference client.
//
//   node --experimental-strip-types conformance.ts keys <dir>          makes the keys
//   node --experimental-strip-types conformance.ts seed <dir> <url>    enlists a member and pushes
//
// The keys are thrown away after the run.
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Repo, buildAuthHeader, generateKeypair } from "./reference.ts";

const [command, dir, url] = process.argv.slice(2);
assert(dir, "a directory is required");
const member = { kind: "human" as const, id: "human:ci" };
const secret = (name: string) => join(dir, `${name}.key`);

if (command === "keys") {
  for (const name of ["root", "member"]) {
    const keys = generateKeypair();
    await writeFile(secret(name), keys.privateKey, { mode: 0o600 });
    await writeFile(join(dir, `${name}.pem`), keys.publicKey);
  }
} else if (command === "seed") {
  assert(url, "a url is required");
  process.env.AVCS_CONFIG_HOME = await mkdtemp(join(tmpdir(), "avcs-home-"));
  const work = await mkdtemp(join(tmpdir(), "avcs-seed-"));
  const root = { keyId: "root", privateKey: await readFile(secret("root"), "utf8") };
  const signWith = { keyId: member.id, privateKey: await readFile(secret("member"), "utf8") };
  const publicKey = await readFile(join(dir, "member.pem"), "utf8");

  const repo = await Repo.init(work);
  const oid = await repo.registerMembership({ actorId: member.id, publicKey, role: "maintainer", root });
  const body = JSON.stringify(await repo.store.get(oid));
  const scope = new URL(url).pathname;
  const enlisted = await fetch(`${url}/objects`, {
    method: "POST",
    headers: { authorization: buildAuthHeader({ ...root, method: "POST", path: "/objects", body, scope }) },
    body,
  });
  assert.equal(enlisted.status, 200, await enlisted.text());

  const intent = await repo.createIntent({ title: "seed", owner: member.id });
  const session = await repo.startSession({ intentOid: intent, actor: member });
  await repo.proposeFileWrite({
    sessionOid: session, intentOid: intent, actor: member, signWith,
    path: "a.txt", content: "seed\n", declaredPurpose: "seed",
  });
  await repo.createCheckpoint("main", "seed");
  const { pushToHub } = await import("./reference.ts");
  const pushed = await pushToHub(work, url, signWith);
  assert(pushed.pushed > 0);

  // A clone comes to the same tree.
  const copy = await mkdtemp(join(tmpdir(), "avcs-copy-"));
  const clone = await Repo.init(copy);
  await clone.pullHub(url);
  assert.equal((await clone.membershipOf(member.id))?.role, "maintainer");
  const tree = async (r: Repo) => (await r.materialize("main")).treeHash;
  assert.equal(await tree(clone), await tree(repo));
  console.log(pushed);
  for (const d of [work, copy, process.env.AVCS_CONFIG_HOME]) await rm(d, { recursive: true, force: true });
} else {
  assert.fail(`unknown command ${command}`);
}
