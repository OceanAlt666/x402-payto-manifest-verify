#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Mutation self-test: proves the tests catch known wrong implementations.
//
// Part 1 applies the seven sabotage modes of the reference verifiers (PROPOSAL.md, "Test vectors and verifiers")
// to a temporary copy of payto-manifest.ts and requires the v1.4.0 vectors to fail exactly the cases the
// reference verifiers record for each mode (verificador/resultados.txt at v1.4.0).
// Part 2 undoes, one at a time, each fix covered by test/regression.mjs and requires that suite to fail.
//
// payto-manifest.ts itself has no sabotage switch and is never modified; copies go to a temporary directory.
//   node test/mutations.mjs
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = readFileSync(path.join(root, "payto-manifest.ts"), "utf8");

const NO_KEY_SET = ["no-key-record", "record-duplicate-tag", "record-two-valid", "rollback-v5-cold-no-floor", "rollback-v5-warm-no-floor", "stripped-record-with-valid-4524-proof", "warm-not-checked-keeps-floor"];
const NO_KEY_LINE = 'if (recs.length !== 1) return stop("not-checked", "no-key-record", "unchecked", "no-key-record");';
const SABOTAGES = [
  {
    name: "collapse-rollback",
    patches: [['const cold = freshness === "dns-only";', "const cold = false;"]],
    fails: ["complete-absent-excluded-cold", "rollback-cold-then-warm", "rollback-v5-cold-min-lowered", "valid-v7-cold-dns-floor"],
  },
  {
    name: "missing-key-as-min0",
    patches: [[NO_KEY_LINE, "if (recs.length !== 1) return afterSignature(0);"]],
    fails: NO_KEY_SET,
  },
  {
    name: "unverified-record-accuses",
    patches: [[NO_KEY_LINE, 'if (recs.length !== 1) return done({ outcome: "refused-rollback", reason: "no-key-record", freshness: null, binding: "mismatch", rollback: "refused", rollback_reason: "no-key-record" });']],
    fails: NO_KEY_SET,
  },
  {
    name: "unsupported-accuses",
    patches: [[
      'const unsupported = (reason: string) => stop("not-checked", reason, "unchecked", reason);',
      'const unsupported = (reason: string) => input.payout_proof_4524 != null ? done({ outcome: "refused-rollback", reason, freshness: null, binding: "mismatch", rollback: "refused", rollback_reason: reason }) : stop("not-checked", reason, "unchecked", reason);',
    ]],
    fails: ["unknown-alg-with-valid-4524-proof", "unknown-version-with-valid-4524-proof", "v2-renamed-fields-with-valid-4524-proof"],
  },
  {
    name: "manifest-overrides-4524",
    patches: [[
      '  const signedOk = res.outcome === "verified" || res.outcome === "not-checked-cold-floor";',
      '  if (res.outcome === "not-checked" && p !== null) res.binding = p;\n  return res;\n  const signedOk = res.outcome === "verified" || res.outcome === "not-checked-cold-floor";',
    ]],
    fails: ["bad-signature-with-4524-mismatch", "bad-signature-with-valid-4524-proof", "k-not-base64url-with-valid-4524-proof", "malformed-with-4524-mismatch", "not-listed-with-4524-mismatch", "origin-mismatch-with-4524-mismatch", "verified-with-4524-mismatch"],
  },
  {
    name: "schema-before-version",
    patches: [[
      'if (Number((doc.v as Num).lexeme) !== 1) return unsupported("unsupported-version");',
      'if (!checkSchemaV1(doc)) return stop("refused-malformed", "schema", "malformed", "malformed");\n  if (Number((doc.v as Num).lexeme) !== 1) return unsupported("unsupported-version");',
    ]],
    fails: ["v2-minimal", "v2-renamed-fields", "v2-renamed-fields-with-valid-4524-proof"],
  },
  {
    name: "not-checked-resets-floor",
    patches: [["if (result.sequence === null) return { ...client };", "if (result.sequence === null) return { ...client, highest_seen: null };"]],
    fails: ["refused-fetch-keeps-floor", "rollback-cold-then-warm", "warm-not-checked-keeps-floor"],
  },
];

// Each undoes one fix that the vectors do not pin; test/regression.mjs must catch it.
const REGRESSIONS = [
  { name: "client state checked for null only", patches: [["return isFloor(v) ? v + 0 : undefined;", "return v as number;"]] },
  { name: "asset lowercased on every eip155 network", patches: [[
    "function assetEq(network: string, entryAsset: string, reqAsset: unknown): boolean {",
    'function assetEq(network: string, entryAsset: string, reqAsset: unknown): boolean {\n  if (typeof reqAsset === "string" && network.startsWith("eip155:")) return asciiLower(entryAsset) === asciiLower(reqAsset);',
  ]] },
  { name: "noncharacters allowed", patches: [["if ((cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe) return true;", ""]] },
  { name: "trailing dots allowed", patches: [
    ['return { origin: flags.includes("host-trailing-dot") ? null : asciiLower(u.origin), host, flags };', "return { origin: asciiLower(u.origin), host, flags };"],
    ['if (kid.endsWith(".") || !kid.endsWith(suffix)', "if (!kid.endsWith(suffix)"],
  ] },
  { name: "ML-DSA self-test stops at key import", patches: [['if (cryptoVerify(null, msg, key, sig) !== true) return "runtime-error";', 'return "supported";']] },
  { name: "crypto exception reported as bad-signature", patches: [["  } catch {\n    return \"error\";\n  }", "  } catch {\n    return \"invalid\";\n  }"]] },
  { name: "DNS lookup exception escapes", patches: [["  } catch {\n    return null;\n  }", "  } catch (e) {\n    throw e;\n  }"]] },
  { name: "nesting limit off by one", patches: [['if ((c === "{" || c === "[") && depth >= MAX_NESTING) fail();', 'if ((c === "{" || c === "[") && depth > MAX_NESTING) fail();']] },
  { name: "DNS promise rejection left unhandled", patches: [["      Promise.resolve(r).then(undefined, () => undefined);\n", ""]] },
  { name: "client state accepted when not a plain record", patches: [['  if (!isRecord(client)) return { ok: false, reason: "client-state-not-record" };\n', ""]] },
  { name: "merge saves the newer state as it is", patches: [[
    "return { highest_seen: max(a.highest_seen, b.highest_seen), pinned_floor: max(a.pinned_floor, b.pinned_floor) };",
    "return { highest_seen: b.highest_seen, pinned_floor: b.pinned_floor };",
  ]] },
];

function mutate(patches) {
  let text = source;
  for (const [from, to] of patches) {
    const n = text.split(from).length - 1;
    if (n !== 1) throw new Error(`patch target found ${n} times (want 1): ${from.slice(0, 80)}`);
    text = text.replace(from, () => to);
  }
  return text;
}
function node(script, implFile, extra = []) {
  return spawnSync(process.execPath, [path.join(root, script), "--impl", implFile, ...extra], { encoding: "utf8" });
}

const dir = mkdtempSync(path.join(tmpdir(), "payto-manifest-mutations-"));
let problems = 0;
try {
  console.log("Part 1: reference sabotage modes against the v1.4.0 vectors");
  for (const s of SABOTAGES) {
    const file = path.join(dir, `${s.name}.mts`);
    writeFileSync(file, mutate(s.patches));
    const r = node("run.mjs", file, ["--json"]);
    const summary = JSON.parse(r.stdout.trim().split("\n").pop());
    const got = [...summary.failed].sort();
    const want = [...s.fails].sort();
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) problems++;
    console.log(`  ${ok ? "caught" : "MISMATCH"}  ${s.name}: fails ${got.length} (${got.join(" ")})${ok ? "" : `; reference fails ${want.length} (${want.join(" ")})`}`);
  }
  console.log("Part 2: undoing each fix beyond the vectors");
  for (const m of REGRESSIONS) {
    const file = path.join(dir, `regression-${REGRESSIONS.indexOf(m)}.mts`);
    writeFileSync(file, mutate(m.patches));
    const vectors = JSON.parse(node("run.mjs", file, ["--json"]).stdout.trim().split("\n").pop());
    const reg = node("test/regression.mjs", file);
    const failing = (reg.stdout.match(/^FAIL /gm) ?? []).length;
    const ok = reg.status !== 0 && failing > 0;
    if (!ok) problems++;
    console.log(`  ${ok ? "caught" : "MISSED"}  ${m.name}: regression fails ${failing} checks; vectors ${vectors.pass}/${vectors.total}`);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
console.log(problems ? `${problems} mutation(s) not caught as expected` : "all mutations caught");
process.exit(problems ? 1 : 0);
