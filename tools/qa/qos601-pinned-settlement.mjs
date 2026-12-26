// #601: one benign operation in a source-pinned disposable Actions fixture.
// Never invoke against a public node. No signing material or deploy ID is persisted.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, realpathSync, lstatSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const sha = /^[0-9a-f]{64}$/;
const gitSha = /^[0-9a-f]{40}$/;
const BASE = "http://127.0.0.1:40403";
const fail = msg => { throw Error(msg); };
const digest = x => createHash("sha256").update(x).digest("hex");
const sleep = ms => new Promise(r => setTimeout(r, ms));
const required = name => process.env[name] || fail("missing " + name);

let phase = "fixture-provenance";
async function main() {
  assert.equal(process.env.GITHUB_ACTIONS, "true", "disposable Actions fixture only");
  const qos = realpathSync(required("QOS_CHECKOUT"));
  const qa = required("QOS_SOURCE_SHA");
  const rholo = required("RHOLO_SOURCE_SHA");
  assert.match(qa, gitSha);
  assert.match(rholo, gitSha);
  const binary = realpathSync(required("RNODE"));
  const binaryDigest = required("RHOLO_BINARY_SHA256");
  assert.match(binaryDigest, sha);
  assert.equal(digest(readFileSync(binary)), binaryDigest, "selected executable digest");
  const runDir = resolve(required("QOS_RUN_DIR"));
  assert.equal(runDir, join(realpathSync(required("RUNNER_TEMP")), "qos601-pinned"));
  assert.ok(lstatSync(runDir).isDirectory());
  const state = JSON.parse(readFileSync(join(runDir, "state.json"), "utf8"));
  assert.equal(state.mode, "bundled");
  assert.equal(state.node_url, BASE);
  assert.equal(state.quantum_os_revision, qa);
  const service = state.services?.node;
  assert.equal(service?.started_by_harness, true);
  assert.ok(Number.isSafeInteger(service.pid) && service.pid > 1);
  assert.equal(realpathSync(`/proc/${service.pid}/exe`), binary, "running executable path");
  assert.equal(digest(readFileSync(`/proc/${service.pid}/exe`)), binaryDigest);

  // The fixture is loopback-only. Caller cannot override requests to target a live node.
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (url, options = {}) => {
    const target = new URL(typeof url === "string" ? url : url.href);
    assert.equal(target.origin, BASE, "refusing a non-loopback request");
    assert.ok(!target.username && !target.password, "refusing URL credentials");
    return originalFetch(url, { ...options, signal: AbortSignal.timeout(10_000), redirect: "error" });
  };
  const { DEFAULT_CONFIG, nodeStatus, deployTerm, registryUriOf, wrapProgram } =
    await import(pathToFileURL(join(qos, "scripts/qos-cli/rholang-client.mjs")).href);
  const get = async path => {
    const response = await fetch(BASE + path);
    if (!response.ok) fail("read HTTP " + response.status);
    return response.json();
  };
  phase = "chain-identity";
  const status = await nodeStatus({ url: BASE });
  assert.equal(status.devMode, true);
  assert.ok(typeof status.shardId === "string" && status.shardId);
  assert.ok(typeof status.networkId === "string" && status.networkId);
  const nodeVersion = typeof status.version === "string" ? status.version : status.version?.node;
  assert.ok(typeof nodeVersion === "string" && nodeVersion.includes(rholo), "reported source SHA");
  const genesis = (await get("/api/v1/shards")).shards?.find(s => s.shardId === status.shardId)?.genesisHash;
  assert.match(genesis ?? "", sha, "node-reported shard genesis");
  const startHeight = status.latestBlockNumber;
  assert.ok(Number.isSafeInteger(startHeight) && startHeight >= 0, "starting height");
  // Use only the existing public throwaway fixture deployer bundled with this checkout.
  const fixture = readFileSync(join(qos, "scripts/localnet/pk.txt"), "utf8");
  const key = fixture.split("\n").find(line => line.startsWith("deployer="))?.split("=")[1]?.trim();
  assert.match(key ?? "", sha, "disposable fixture key unavailable");
  const nonce = 1;
  const expected = 601;
  const cfg = { ...DEFAULT_CONFIG, url: BASE, shard: status.shardId, key, nonce };
  phase = "benign-admission";
  const result = await deployTerm(cfg, "return!(601)", { waitAttempts: 0 });
  assert.equal(result.ok, true, "fixture operation not admitted");
  assert.match(result.sig ?? "", /^[0-9a-f]{16,144}$/);
  assert.equal(result.resultNonce, nonce);
  const id = result.sig;
  assert.equal(result.message.match(/^Success!\s*DeployId is:\s*([a-f0-9]+)\s*$/i)?.[1]?.toLowerCase(), id,
               "acknowledgement did not identify submitted operation");
  phase = "settlement";
  let row;
  for (let i = 0; i < 90; i++) {
    const candidate = await get("/api/v1/deploy-settlement/" + encodeURIComponent(id)).catch(() => null);
    if (candidate?.deployId === id && candidate.finalized === true) {
      assert.equal(candidate.stage, "finalizedSuccess");
      assert.equal(candidate.settlementConfirmed, true);
      assert.match(candidate.blockHash ?? "", sha);
      row = candidate;
      break;
    }
    await sleep(1500);
  }
  assert.ok(row, "finalizedSuccess not observed (no retry submission)");
  const blockHash = row.blockHash;
  phase = "execution-linkage";
  const executed = (await get("/api/v1/deploy-status/" + encodeURIComponent(id))).ProcessedWithSuccess;
  assert.equal(executed?.block?.blockHash, blockHash, "settlement and execution disagree");
  // Ordinary signed client writes the nonce-bound return value into its own registry
  // slot. Read that value at the exact settled block, never a mutable latest-state fallback.
  phase = "pinned-return-read";
  const uri = registryUriOf(key);
  const term = wrapProgram(`new lookup(\`rho:registry:lookup\`), stored in {
    lookup!(\`${uri}\`, *stored) |
    for (@record <- stored) {
      match record { (n, value) => { return!((n, value)) } _ => { Nil } }
    }
  }`, "eval");
  const read = await fetch(BASE + "/api/explore-deploy-by-block-hash", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ term, blockHash, usePreStateHash: false }),
  });
  assert.equal(read.ok, true, "pinned result read unavailable");
  const pinned = await read.json();
  assert.equal(pinned?.block?.blockHash, blockHash, "result not read at settled block");
  assert.ok(Array.isArray(pinned.expr) && pinned.expr.length === 1, "expected one result");
  function contents(node, tag) {
    assert.ok(node && typeof node === "object" && Object.keys(node).length === 1 && tag in node,
      "unexpected expression tag (expected " + tag + ")");
    const v = node[tag];
    return v && typeof v === "object" && !Array.isArray(v) &&
      Object.keys(v).length === 1 && "data" in v ? v.data : v;
  }
  let expression = pinned.expr[0];
  if (expression && "ExprPar" in expression) {
    const parts = contents(expression, "ExprPar");
    assert.ok(Array.isArray(parts) && parts.length === 1);
    expression = parts[0];
  }
  const tuple = contents(expression, "ExprTuple");
  assert.ok(Array.isArray(tuple) && tuple.length === 2);
  assert.equal(String(contents(tuple[0], "ExprInt")), String(nonce));
  assert.equal(String(contents(tuple[1], "ExprInt")), String(expected));
  phase = "final-identities";
  const end = await nodeStatus({ url: BASE });
  assert.equal(end.networkId, status.networkId);
  assert.equal(end.shardId, status.shardId);
  const endHeight = end.latestBlockNumber;
  assert.ok(Number.isSafeInteger(endHeight) && endHeight > startHeight, "node height did not advance");
  assert.equal(digest(readFileSync(`/proc/${service.pid}/exe`)), binaryDigest);
  phase = "evidence-record";
  const evidence = {
    schema: "qos601-pinned-disposable-settlement/1",
    scope: "single disposable local node; node-reported settlement, not independent consensus or public acceptance",
    qosSource: qa, rholoSource: rholo, binarySha256: binaryDigest, nodeReportedVersion: nodeVersion,
    networkId: status.networkId, shardId: status.shardId, genesisHash: genesis,
    startHeight, endHeight, deployIdSha256: digest(id), blockHash,
    admitted: true, execution: "ProcessedWithSuccess", settlement: "finalizedSuccess",
    nodeReportedFinality: true, settlementConfirmed: true, sameDeployAndBlock: true,
    resultReadBlockHash: pinned.block.blockHash, resultNonce: nonce, resultValue: expected,
    independentConsensusVerified: false, publicAcceptanceVerified: false,
    observedUtc: new Date().toISOString(),
  };
  writeFileSync(required("QOS601_EVIDENCE_FILE"), JSON.stringify(evidence, null, 2) + "\n", { mode: 0o600 });
  console.log("PASS: exact source, executable digest, settled operation and pinned readable result");
}
main().catch(() => { console.error("FAIL: pinned settlement qualification incomplete at " + phase + "; no success artifact"); process.exitCode = 1; });
