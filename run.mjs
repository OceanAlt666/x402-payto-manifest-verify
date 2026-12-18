#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Runs the x402 signed payout manifest conformance vectors (x402-foundation/x402#4564) against payto-manifest.ts.
// Offline: each vector carries the manifest body, the TXT records, the client state and the #4524 result.
//
//   node run.mjs                      pinned vectors/v1.4.0.json (sha256 checked first)
//   node run.mjs <vectors.json>       another vector file (no hash check)
//   node run.mjs --impl <file.ts>     another copy of the verifier (used by test/mutations.mjs)
//   node run.mjs --json               print one JSON summary line at the end
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const PINNED = { file: "vectors/v1.4.0.json", release: "1.4.0", sha256: "efcd371f8ece325496a8818c7e68e8b9043b283067f49163b71e759dbf238008" };

if (!process.features.typescript) {
  console.error(`Node ${process.versions.node} cannot load .ts files directly. Use Node 22.18 or later (or Node 22.6+ with --experimental-strip-types).`);
  process.exit(2);
}

const args = process.argv.slice(2);
let implPath = null;
let json = false;
const rest = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--impl") implPath = args[++i];
  else if (args[i] === "--json") json = true;
  else rest.push(args[i]);
}
const vecUrl = rest[0] ? pathToFileURL(rest[0]) : new URL(PINNED.file, import.meta.url);
const impl = await import(implPath ? pathToFileURL(implPath).href : new URL("./payto-manifest.ts", import.meta.url).href);
const { verifyPaytoManifest, nextClientState } = impl;
const mlDsa65Support = impl.mlDsa65Support ?? (() => (impl.mlDsa65Supported?.() ? "supported" : "unknown"));

const raw = readFileSync(vecUrl);
const sha = createHash("sha256").update(raw).digest("hex");
const V = JSON.parse(raw.toString("utf8"));
const pinnedOk = rest[0] ? null : sha === PINNED.sha256;
console.log(`vectors: release ${V.release} (schema_version ${V.schema_version}), ${V.vectors.length} cases, sha256 ${sha}`
  + (pinnedOk === null ? "" : pinnedOk ? ` (matches upstream v${PINNED.release})` : ` (DOES NOT MATCH upstream v${PINNED.release})`));
console.log(`runtime: Node ${process.versions.node}, OpenSSL ${process.versions.openssl}, ML-DSA-65 via built-in crypto: ${mlDsa65Support()}`);
if (pinnedOk === false) process.exit(2);

const FIELDS = ["outcome", "reason", "freshness", "binding", "rollback", "rollback_reason"];
const pick = (r) => Object.fromEntries(FIELDS.map((f) => [f, r[f] ?? null]));
const diff = (got, exp) => FIELDS.filter((f) => f in exp && (got[f] ?? null) !== exp[f]).map((f) => `${f}=${got[f]} (want ${exp[f]})`);
const usesMlDsa = (input) => [input, ...(input.steps ?? [])].some((s) => typeof s.manifest_text === "string" && s.manifest_text.includes('"ML-DSA-65"'));

function runVector(v) {
  const problems = [];
  if (!v.input.steps) {
    problems.push(...diff(pick(verifyPaytoManifest(v.input)), v.expected));
    return problems;
  }
  // Steps carry client state: highest_seen rises only after a step that passed steps 1 to 8.
  let client = { highest_seen: null, pinned_floor: null, ...v.input.client };
  let last = null;
  v.input.steps.forEach((st, i) => {
    const res = verifyPaytoManifest({ ...st, client });
    client = nextClientState(client, res);
    last = pick(res);
    const exp = v.expected.steps[i];
    for (const d of diff(last, exp)) problems.push(`step ${i + 1}: ${d}`);
    for (const k of ["highest_seen", "pinned_floor"]) {
      if (client[k] !== exp.client_after[k]) problems.push(`step ${i + 1}: client_after.${k}=${client[k]} (want ${exp.client_after[k]})`);
    }
  });
  problems.push(...diff(last, v.expected).map((d) => `final: ${d}`));
  return problems;
}

let pass = 0;
const failed = [];
for (const v of V.vectors) {
  let problems;
  try { problems = runVector(v); } catch (e) { problems = [`threw ${e?.message ?? e}`]; }
  if (!problems.length) { pass++; continue; }
  const note = mlDsa65Support() !== "supported" && usesMlDsa(v.input) ? ` [ML-DSA-65: ${mlDsa65Support()}]` : "";
  failed.push(v.id);
  console.log(`FAIL ${v.id}${note}: ${problems.join("; ")}`);
}
console.log(`${pass}/${V.vectors.length} pass` + (failed.length ? `; failing: ${failed.join(" ")}` : ""));
if (json) console.log(JSON.stringify({ pass, total: V.vectors.length, failed }));
process.exit(failed.length ? 1 : 0);
