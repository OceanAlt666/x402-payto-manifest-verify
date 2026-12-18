#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Regression cases for behaviour the v1.4.0 vectors do not pin (see README.md, "Behaviour beyond the vectors").
// Manifests are signed here with a throwaway Ed25519 key, so every refusal below is of a correctly signed
// manifest: the case fails only if the verifier would have accepted it.
//
//   node test/regression.mjs [--impl <file.ts>]
// The ML-DSA-65 runtime cases run in child processes that patch node:crypto before loading the verifier.
import crypto, { generateKeyPairSync, sign } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const implIdx = args.indexOf("--impl");
const implPath = implIdx >= 0 ? args[implIdx + 1] : null;
const implUrl = implPath ? pathToFileURL(implPath).href : new URL("../payto-manifest.ts", import.meta.url).href;
const vectors = JSON.parse(readFileSync(new URL("../vectors/v1.4.0.json", import.meta.url), "utf8")).vectors;
const vector = (id) => vectors.find((v) => v.id === id);

// ── Child mode: patch node:crypto, then load the verifier ────────────────────────────────────────
const simIdx = args.indexOf("--simulate");
if (simIdx >= 0) {
  const mode = args[simIdx + 1];
  const realCreate = crypto.createPublicKey;
  const realVerify = crypto.verify;
  const MLDSA_SPKI = Buffer.from("308207b2", "hex");
  const isMlDsaSpki = (o) => Buffer.isBuffer(o?.key) && o.key.subarray(0, 4).equals(MLDSA_SPKI);
  const typeOf = (k) => k?.asymmetricKeyType;
  if (mode === "import-unsupported") {
    // What a runtime without ML-DSA (Node 22, OpenSSL 3.0) does with an ML-DSA SPKI.
    crypto.createPublicKey = (o) => {
      if (isMlDsaSpki(o)) throw Object.assign(new Error("error:1E08010C:DECODER routines::unsupported"), { code: "ERR_OSSL_UNSUPPORTED" });
      return realCreate(o);
    };
  } else if (mode === "import-other-error") {
    crypto.createPublicKey = (o) => { if (isMlDsaSpki(o)) throw new Error("internal failure"); return realCreate(o); };
  } else if (mode === "selftest-false") {
    crypto.verify = (a, d, k, s) => (typeOf(k) === "ml-dsa-65" ? false : realVerify(a, d, k, s));
  } else if (mode === "selftest-always-true") {
    crypto.verify = (a, d, k, s) => (typeOf(k) === "ml-dsa-65" ? true : realVerify(a, d, k, s));
  } else if (mode === "verify-throws-mldsa") {
    crypto.verify = (a, d, k, s) => { if (typeOf(k) === "ml-dsa-65") throw new Error("internal failure"); return realVerify(a, d, k, s); };
  } else if (mode === "verify-throws-ed25519") {
    crypto.verify = (a, d, k, s) => { if (typeOf(k) === "ed25519") throw new Error("internal failure"); return realVerify(a, d, k, s); };
  } else {
    throw new Error(`unknown mode ${mode}`);
  }
  syncBuiltinESMExports();
  const impl = await import(implUrl);
  const pick = (r) => ({ outcome: r.outcome, reason: r.reason, rollback_reason: r.rollback_reason, signature: r.signature, alg: r.alg });
  const out = { support: impl.mlDsa65Support?.() ?? "unknown" };
  for (const id of ["mldsa65-valid", "mldsa65-tampered", "valid-v7-warm"]) out[id] = pick(impl.verifyPaytoManifest(vector(id).input));
  console.log(JSON.stringify(out));
  process.exit(0);
}

// ── Child mode: a DNS lookup that returns a promise must not leave a rejection unhandled ──────────
// The listener only counts: the exit code is 3 if any rejection went unhandled, 0 otherwise.
const dnsIdx = args.indexOf("--dns-promise");
if (dnsIdx >= 0) {
  const mode = args[dnsIdx + 1];
  let unhandled = 0;
  process.on("unhandledRejection", () => { unhandled++; });
  const impl = await import(implUrl);
  const input = vector("valid-v7-warm").input;
  const kid = Object.keys(input.dns)[0];
  // Each entry builds the dns argument only when its mode runs.
  const lookups = {
    "resolve": () => () => Promise.resolve(input.dns[kid]),
    "reject": () => () => Promise.reject(new Error("SERVFAIL")),
    "async-throw": () => async () => { throw new Error("timeout"); },
    "late-reject": () => () => new Promise((_, reject) => setTimeout(() => reject(new Error("timeout")), 5)),
    "map-value-rejects": () => ({ [kid]: Promise.reject(new Error("SERVFAIL")) }),
    "thenable-rejects": () => () => ({ then: (_, reject) => reject(new Error("SERVFAIL")) }),
  };
  let out = {};
  if (mode === "control") {
    Promise.reject(new Error("control")); // proves the listener sees an unhandled rejection
  } else {
    if (!(mode in lookups)) throw new Error(`unknown mode ${mode}`);
    const r = impl.verifyPaytoManifest({ ...input, dns: lookups[mode]() });
    out = { outcome: r.outcome, reason: r.reason, rollback_reason: r.rollback_reason, binding: r.binding };
  }
  await new Promise((resolve) => setTimeout(resolve, 50));
  await new Promise((resolve) => setImmediate(resolve));
  console.log(JSON.stringify({ ...out, unhandled }));
  process.exit(unhandled ? 3 : 0);
}

const impl = await import(implUrl);
const { verifyPaytoManifest, nextClientState, resourceOrigin } = impl;
const mlDsa65Support = impl.mlDsa65Support ?? (() => "unknown");

// ── Harness ──────────────────────────────────────────────────────────────────────────────────────
let count = 0;
let failures = 0;
const same = (a, b) => (typeof a === "object" && a !== null ? JSON.stringify(a) === JSON.stringify(b) : Object.is(a, b));
function expect(name, got, want) {
  count++;
  const bad = Object.keys(want).filter((k) => !same(got?.[k], want[k]));
  if (bad.length) {
    failures++;
    console.log(`FAIL ${name}: ${bad.map((k) => `${k}=${JSON.stringify(got?.[k])} (want ${JSON.stringify(want[k])})`).join("; ")}`);
  }
}
function expectThat(name, check, detail = "") {
  count++;
  let ok;
  try { ok = check(); } catch (e) { ok = false; detail = `threw ${e?.message ?? e}`; }
  if (!ok) { failures++; console.log(`FAIL ${name}${detail ? `: ${detail}` : ""}`); }
}

// ── Fixtures: a throwaway key and a signer ───────────────────────────────────────────────────────
const DOMAIN = "x402-payto-manifest:v1\n";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const PUB = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("base64url");
const HOST = "api.example.com";
const PAYTO = "0x523528dbadea045ab0b2f9b6f21a70150fc40d34";
const USDC_BASE = "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const RECORD = `v=x402key1; alg=Ed25519; k=${PUB}; use=payto; min=7`;
const WARM = { highest_seen: 7, pinned_floor: null };

// The test's own JCS, written independently of the verifier, for plain JSON values with integer numbers.
const jcs = (v) => (v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? `[${v.map(jcs).join(",")}]`
  : `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`);

function signed(over = {}, { host = HOST } = {}) {
  const m = {
    v: 1, origin: `https://${host}`, sequence: 7, issued_at: "2026-11-17T00:00:00Z", complete: true,
    entries: [{ network: "eip155:8453", address: PAYTO, asset: USDC_BASE }],
    alg: "Ed25519", kid: `s1._x402key.${host}`, ...over,
  };
  delete m.sig;
  m.sig = sign(null, Buffer.from(DOMAIN + jcs(m), "utf8"), privateKey).toString("base64url");
  return m;
}
function run(opts = {}) {
  const { manifest = signed(), text, request = {}, client = WARM, p } = opts;
  const dns = "dns" in opts ? opts.dns : { [manifest.kid.toLowerCase()]: [RECORD] };
  return safe(() => verifyPaytoManifest({
    request: { resource: `https://${HOST}/v1/forecast`, network: "eip155:8453", payTo: PAYTO, asset: USDC_BASE, ...request },
    manifest_text: text ?? JSON.stringify(manifest),
    dns,
    client,
    ...(p ? { payout_proof_4524: p } : {}),
  }));
}
// A verifier that throws fails the case instead of stopping the run.
function safe(f) {
  try { return f(); } catch (e) { return { outcome: `threw ${e?.message ?? e}` }; }
}
const VERIFIED = { outcome: "verified", freshness: "warm", binding: "verified", rollback: "checked" };
const EXCLUDED = { outcome: "excluded", binding: "mismatch" };

expect("fixture: a correctly signed manifest verifies", run(), VERIFIED);

// ── P1-1 client state: only null/omitted or an integer in 0..2^53-1 ─────────────────────────────
const damaged = [NaN, Infinity, -Infinity, -1, 1.2, 7.5, "7", "broken", 2 ** 53, Number.MAX_VALUE, true, {}, []];
for (const bad of damaged) {
  const label = typeof bad === "number" ? String(bad) : JSON.stringify(bad);
  const stopped = { outcome: "client-state-invalid", freshness: null, rollback: "not-checked", rollback_reason: "client-state-invalid", binding: "unchecked", sequence: null };
  expect(`client: highest_seen=${label} is reported, not warm`, run({ client: { highest_seen: bad, pinned_floor: null } }), { ...stopped, reason: "highest-seen-invalid" });
  expect(`client: pinned_floor=${label} is reported, not pinned`, run({ client: { highest_seen: null, pinned_floor: bad } }), { ...stopped, reason: "pinned-floor-invalid" });
  expect(`client: highest_seen=${label} with a valid #4524 proof stays unchecked`, run({ client: { highest_seen: bad, pinned_floor: null }, p: "verified" }), { outcome: "client-state-invalid", binding: "unchecked" });
  // Old behaviour: a sequence-5 manifest against a damaged highest_seen came back verified/checked.
  expect(`client: highest_seen=${label} cannot let a lower sequence through`, run({ manifest: signed({ sequence: 5 }), client: { highest_seen: bad, pinned_floor: null }, dns: { [`s1._x402key.${HOST}`]: [RECORD.replace("min=7", "min=0")] } }), { outcome: "client-state-invalid" });
}
expect("client: #4524 mismatch is kept on a damaged state", run({ client: { highest_seen: NaN, pinned_floor: null }, p: "mismatch" }), { outcome: "client-state-invalid", binding: "mismatch" });
expect("client: null client object", run({ client: null }), { outcome: "client-state-invalid", reason: "client-state-missing" });
expect("client: highest_seen=0 is a real floor (warm)", run({ client: { highest_seen: 0, pinned_floor: null } }), VERIFIED);
expect("client: pinned_floor=0 is a real floor (pinned)", run({ client: { highest_seen: null, pinned_floor: 0 } }), { outcome: "verified", freshness: "pinned", rollback: "checked" });
expect("client: omitted fields are no state (cold)", run({ client: {} }), { outcome: "not-checked-cold-floor", freshness: "dns-only" });
expect("client: 2^53-1 is accepted", run({ client: { highest_seen: 2 ** 53 - 1, pinned_floor: null } }), { outcome: "refused-rollback", reason: "below-highest-seen" });

const okRes = run();
// The client state must be a plain record (prototype Object.prototype or null). Anything else is damaged,
// not "no state": an array would otherwise read as two omitted fields, i.e. a cold client.
const notRecords = [
  ["[]", []],
  ["[7, null]", [7, null]],
  ["an array carrying the two fields", Object.assign([], { highest_seen: 7, pinned_floor: null })],
  ["a function", () => {}],
  ["a function carrying the two fields", Object.assign(() => {}, { highest_seen: 7, pinned_floor: null })],
  ["a Date", new Date(0)],
  ["a Map", new Map([["highest_seen", 7], ["pinned_floor", null]])],
  ["a Set", new Set()],
  ["a promise (store.get without await)", Promise.resolve({ highest_seen: 7, pinned_floor: null })],
  ["a boxed number", Object(7)],
  ["a RegExp", /x/],
  ["a class instance", new (class State { highest_seen = 7; pinned_floor = null; })()],
  ["an object inheriting the fields", Object.create({ highest_seen: 7, pinned_floor: null })],
];
for (const [label, bad] of notRecords) {
  expect(`client: ${label} is client-state-invalid, not a cold client`, run({ client: bad }),
    { outcome: "client-state-invalid", reason: "client-state-not-record", freshness: null, rollback: "not-checked", rollback_reason: "client-state-invalid", binding: "unchecked", sequence: null });
  expectThat(`nextClientState: ${label} is returned as it is`, () => nextClientState(bad, okRes) === bad);
}
expect("client: undefined client object", safe(() => verifyPaytoManifest({ ...vector("valid-v7-warm").input, client: undefined })), { outcome: "client-state-invalid", reason: "client-state-missing" });
const nullProto = Object.assign(Object.create(null), { highest_seen: 7, pinned_floor: null });
expect("client: a null-prototype record is accepted", run({ client: nullProto }), VERIFIED);
expect("client: a record from JSON.parse is accepted", run({ client: JSON.parse('{"highest_seen":7,"pinned_floor":null}') }), VERIFIED);
expect("client: a record from structuredClone is accepted", run({ client: structuredClone(WARM) }), VERIFIED);

expectThat("nextClientState: valid state rises to the verified sequence", () => same(nextClientState({ highest_seen: 3, pinned_floor: null }, okRes), { highest_seen: 7, pinned_floor: null }));
expectThat("nextClientState: never lowers", () => same(nextClientState({ highest_seen: 9, pinned_floor: 2 }, okRes), { highest_seen: 9, pinned_floor: 2 }));
for (const bad of [NaN, -1, 1.5, "9", Infinity]) {
  expectThat(`nextClientState: damaged highest_seen=${String(bad)} is returned untouched`,
    () => Object.is(nextClientState({ highest_seen: bad, pinned_floor: null }, okRes).highest_seen, bad));
}
for (const seq of [NaN, -1, 1.5, "9", Infinity, 2 ** 53]) {
  expectThat(`nextClientState: result.sequence=${String(seq)} is ignored`,
    () => nextClientState({ highest_seen: 7, pinned_floor: null }, { ...okRes, sequence: seq }).highest_seen === 7);
}
expectThat("nextClientState: a null client is not rebuilt", () => nextClientState(null, okRes) === null);
expectThat("nextClientState: client-state-invalid result changes nothing", () => Object.is(nextClientState({ highest_seen: NaN, pinned_floor: null }, run({ client: { highest_seen: NaN, pinned_floor: null } })).highest_seen, NaN));

// ── mergeClientState: saving never lowers a floor, whatever order concurrent requests finish in ────
const merge = (stored, next) => impl.mergeClientState(stored, next);
const S = (highest_seen, pinned_floor = null) => ({ highest_seen, pinned_floor });
expectThat("merge: a higher sequence is saved", () => same(merge(S(7), S(9)), S(9)));
expectThat("merge: a lower sequence never lowers highest_seen", () => same(merge(S(9), S(6)), S(9)));
expectThat("merge: pinned_floor is never lowered (next carries an older null)", () => same(merge(S(9, 4), S(9)), S(9, 4)));
expectThat("merge: pinned_floor is never lowered (next carries a lower value)", () => same(merge(S(9, 4), S(9, 2)), S(9, 4)));
expectThat("merge: pinned_floor may rise", () => same(merge(S(5, 3), S(5, 4)), S(5, 4)));
expectThat("merge: empty stored state takes the new one", () => same(merge(S(null), S(7)), S(7)));
expectThat("merge: 0 is a floor, not empty", () => same(merge(S(0, 0), S(null)), S(0, 0)));
expectThat("merge: omitted fields count as null", () => same(merge({}, S(7)), S(7)));
for (const [label, bad] of [["NaN highest_seen", S(NaN)], ["negative pinned_floor", S(1, -1)], ["an array", []], ["null", null], ["a promise", Promise.resolve(S(7))]]) {
  expectThat(`merge: damaged stored state (${label}) gives null, nothing to save`, () => merge(bad, S(7)) === null);
  expectThat(`merge: damaged new state (${label}) gives null, nothing to save`, () => merge(S(7), bad) === null);
}
{
  // Two payments read highest_seen 5 at the same time; one verifies sequence 7, the other sequence 6.
  // 7 is saved first, 6 second. A plain put would leave 6; merging with the stored value keeps 7.
  const seq7 = run({ manifest: signed({ sequence: 7 }), client: S(5) });
  const seq6 = run({ manifest: signed({ sequence: 6 }), client: S(5), dns: { [`s1._x402key.${HOST}`]: [RECORD.replace("min=7", "min=0")] } });
  expectThat("merge: concurrent saves in the wrong order keep the highest sequence", () => {
    let stored = S(5);
    for (const res of [seq7, seq6]) stored = merge(stored, nextClientState(S(5), res));
    return seq7.sequence === 7 && seq6.sequence === 6 && same(stored, S(7));
  });
}

// ── P1-2 asset: CAIP-19 structure, chain = network, only an ERC-20 contract address ignores case ──
const withAsset = (asset, extra = {}) => signed({ entries: [{ network: "eip155:8453", address: PAYTO, asset, ...extra }] });
const CHECKSUM_USDC = "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
expect("asset: ERC-20 address differing only in checksum case matches", run({ request: { asset: CHECKSUM_USDC } }), VERIFIED);
expect("asset: namespace case differs (erc20 vs ERC20)", run({ request: { asset: USDC_BASE.replace("erc20", "ERC20") } }), EXCLUDED);
expect("asset: unknown namespace compares the reference exactly", run({ manifest: withAsset("eip155:8453/custom:AbC"), request: { asset: "eip155:8453/custom:aBc" } }), EXCLUDED);
expect("asset: unknown namespace, identical bytes", run({ manifest: withAsset("eip155:8453/custom:AbC"), request: { asset: "eip155:8453/custom:AbC" } }), VERIFIED);
const NFT = "eip155:8453/erc721:0x06012c8cf97bead5deae237070f9587f8e7a266d";
expect("asset: ERC-721 token id case differs", run({ manifest: withAsset(`${NFT}/aB1`), request: { asset: `${NFT}/Ab1` } }), EXCLUDED);
expect("asset: ERC-721 contract case differs (only ERC-20 is normalised)", run({ manifest: withAsset(`${NFT}/1`), request: { asset: `${NFT.replace("0x06012c8cf97bead5deae237070f9587f8e7a266d", "0x06012c8cf97BEaD5deAe237070F9587f8E7A266d")}/1` } }), EXCLUDED);
expect("asset: ERC-721 identical", run({ manifest: withAsset(`${NFT}/1`), request: { asset: `${NFT}/1` } }), VERIFIED);
expect("asset: entry on eip155:8453 declaring an eip155:1 asset never matches", run({ manifest: withAsset("eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"), request: { asset: "eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48" } }), EXCLUDED);
expect("asset: both empty strings never match", run({ manifest: withAsset(""), request: { asset: "" } }), EXCLUDED);
expect("asset: entry pins an asset, 402 names none (omitted)", run({ request: { asset: undefined } }), EXCLUDED);
expect("asset: entry pins an asset, 402 names none (null)", run({ request: { asset: null } }), EXCLUDED);
expect("asset: entry pins an asset, 402 sends an empty string", run({ request: { asset: "" } }), EXCLUDED);
expect("asset: not CAIP-19 (bare contract address) never matches", run({ manifest: withAsset("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"), request: { asset: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" } }), EXCLUDED);
const noAsset = signed({ entries: [{ network: "eip155:8453", address: PAYTO }] });
expect("asset: entry without asset matches any 402 asset (spec)", run({ manifest: noAsset, request: { asset: "eip155:8453/erc20:0x0000000000000000000000000000000000000001" } }), VERIFIED);
expect("asset: entry without asset matches a 402 without asset (spec)", run({ manifest: noAsset, request: { asset: undefined } }), VERIFIED);
const SOL = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const SOL_PAYTO = "Fq8Xr4d9mVb2LkTzWcN7pQh3sYeJ6uRaG5oKiB1nDxEt";
const solManifest = signed({ entries: [{ network: SOL, address: SOL_PAYTO, asset: `${SOL}/token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` }] });
expect("asset: Solana token reference is case-sensitive", run({ manifest: solManifest, request: { network: SOL, payTo: SOL_PAYTO, asset: `${SOL}/token:epjfwdd5aufqssqem2qn1xzybapc8g4weggkzwytdt1v` } }), EXCLUDED);
expect("asset: Solana token identical", run({ manifest: solManifest, request: { network: SOL, payTo: SOL_PAYTO, asset: `${SOL}/token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` } }), VERIFIED);

// ── P2-1 I-JSON noncharacters, literal and escaped, in values and in member names ────────────────
function withText(value, { asKey = false, escaped = null } = {}) {
  const m = signed(asKey ? { [value]: 1 } : { note: `x${value}y` });
  let text = JSON.stringify(m);
  if (escaped) text = text.split(value).join(escaped);
  return { manifest: m, text };
}
const nonchars = [
  ["U+FDD0", "\uFDD0", "\\ufdd0"], ["U+FDEF", "\uFDEF", "\\uFDEF"], ["U+FFFE", "\uFFFE", "\\ufffe"], ["U+FFFF", "\uFFFF", "\\uFFFF"],
  ["U+1FFFE", String.fromCodePoint(0x1fffe), "\\ud83f\\udffe"], ["U+1FFFF", String.fromCodePoint(0x1ffff), "\\uD83F\\uDFFF"],
  ["U+10FFFE", String.fromCodePoint(0x10fffe), "\\udbff\\udffe"], ["U+10FFFF", String.fromCodePoint(0x10ffff), "\\udbff\\udfff"],
];
const MALFORMED_JSON = { outcome: "refused-malformed", reason: "invalid-json", binding: "malformed" };
for (const [name, raw, esc] of nonchars) {
  expect(`I-JSON: literal ${name} in a value`, run(withText(raw)), MALFORMED_JSON);
  expect(`I-JSON: escaped ${name} in a value`, run(withText(raw, { escaped: esc })), MALFORMED_JSON);
  expect(`I-JSON: literal ${name} in a member name`, run(withText(raw, { asKey: true })), MALFORMED_JSON);
  expect(`I-JSON: escaped ${name} in a member name`, run(withText(raw, { asKey: true, escaped: esc })), MALFORMED_JSON);
}
for (const [name, raw, esc] of [["U+FDCF", "\uFDCF", "\\ufdcf"], ["U+FDF0", "\uFDF0", "\\ufdf0"], ["U+FFFD", "\uFFFD", "\\ufffd"], ["U+1FFFD", String.fromCodePoint(0x1fffd), "\\ud83f\\udffd"]]) {
  expect(`I-JSON: ${name} next to the excluded range is allowed (literal)`, run(withText(raw)), VERIFIED);
  expect(`I-JSON: ${name} next to the excluded range is allowed (escaped)`, run(withText(raw, { escaped: esc })), VERIFIED);
}

// ── P2-2 trailing dots, origin normalisation, resource flags ─────────────────────────────────────
const dotHost = `${HOST}.`;
const dotManifest = signed({ origin: `https://${dotHost}`, kid: `s1._x402key.${dotHost}` });
const bothDns = { [`s1._x402key.${dotHost}`]: [RECORD], [`s1._x402key.${HOST}`]: [RECORD] };
expect("dot: resource host, origin and kid all ending in '.'", run({ manifest: dotManifest, request: { resource: `https://${dotHost}/v1/forecast` }, dns: bothDns }),
  { outcome: "refused-origin", reason: "origin-mismatch", origin: null, resource_flags: ["host-trailing-dot"] });
expect("dot: kid ending in '.' is refused on its own", run({ manifest: signed({ kid: `s1._x402key.${dotHost}` }), dns: bothDns }), { outcome: "refused-origin", reason: "kid-outside-origin" });
expect("origin: uppercase host and default port normalise", run({ request: { resource: `https://API.Example.COM:443/v1/forecast` } }), { ...VERIFIED, origin: `https://${HOST}`, resource_flags: [] });
expect("origin: explicit non-default port is a different origin", run({ request: { resource: `https://${HOST}:8443/v1/forecast` } }), { outcome: "refused-origin", reason: "origin-mismatch", origin: `https://${HOST}:8443` });
const idn = "xn--bcher-kva.example";
expect("origin: IDN resource matches a punycode origin and kid", run({ manifest: signed({}, { host: idn }), request: { resource: "https://bücher.example/pay" }, dns: { [`s1._x402key.${idn}`]: [RECORD] } }), { ...VERIFIED, origin: `https://${idn}` });
expect("origin: a Unicode origin in the body is refused", run({ manifest: signed({ origin: "https://bücher.example", kid: `s1._x402key.${idn}` }), request: { resource: "https://bücher.example/pay" }, dns: { [`s1._x402key.${idn}`]: [RECORD] } }), { outcome: "refused-origin", reason: "origin-mismatch" });
expect("flags: http resource is reported", run({ manifest: signed({ origin: `http://${HOST}` }), request: { resource: `http://${HOST}/v1/forecast` } }), { outcome: "verified", resource_flags: ["not-https"] });
expect("flags: credentials in the URL are reported", run({ request: { resource: `https://user:pw@${HOST}/v1/forecast` } }), { outcome: "verified", resource_flags: ["credentials-in-url"] });
expectThat("resourceOrigin: same key as step 4", () => same(resourceOrigin("https://API.example.com:443/x?y"), { origin: `https://${HOST}`, host: HOST, flags: [] }));
expectThat("resourceOrigin: trailing dot has no key", () => same(resourceOrigin(`https://${dotHost}/x`), { origin: null, host: dotHost, flags: ["host-trailing-dot"] }));
expectThat("resourceOrigin: non-URL", () => resourceOrigin("not a url") === null && resourceOrigin(42) === null && resourceOrigin("data:text/plain,x") === null);

// ── P2-3 ML-DSA-65: known-answer self-test, three runtime states ─────────────────────────────────
const here = fileURLToPath(import.meta.url);
function simulate(mode) {
  const r = spawnSync(process.execPath, [here, "--simulate", mode, ...(implPath ? ["--impl", implPath] : [])], { encoding: "utf8" });
  try { return JSON.parse(r.stdout.trim().split("\n").pop()); } catch { return { error: (r.stderr || r.stdout).slice(0, 300) }; }
}
const NOT_CHECKED_ALG = { outcome: "not-checked", reason: "unsupported-alg", rollback_reason: "unsupported-alg", alg: "ML-DSA-65" };
if (mlDsa65Support() === "supported") {
  expect("ML-DSA: this runtime passes the self-test", { support: mlDsa65Support() }, { support: "supported" });
  expect("ML-DSA: mldsa65-valid reports its algorithm", verifyPaytoManifest(vector("mldsa65-valid").input), { outcome: "verified", alg: "ML-DSA-65", signature: "valid" });
  expect("ML-DSA: mldsa65-tampered is invalid", verifyPaytoManifest(vector("mldsa65-tampered").input), { outcome: "refused-signature", alg: "ML-DSA-65", signature: "invalid" });
} else {
  console.log(`note: ML-DSA-65 is ${mlDsa65Support()} in this runtime; only the key-import simulations run`);
}
// The first two fail key import and run anywhere; the other three alter a runtime that can verify ML-DSA-65.
const simulations = [["import-unsupported", "runtime-unsupported"], ["import-other-error", "runtime-error"]];
if (mlDsa65Support() === "supported") simulations.push(["selftest-false", "runtime-error"], ["selftest-always-true", "runtime-error"], ["verify-throws-mldsa", "runtime-error"]);
for (const [mode, support] of simulations) {
  const s = simulate(mode);
  expect(`ML-DSA simulated ${mode}: self-test result`, s, { support });
  expect(`ML-DSA simulated ${mode}: valid manifest is not-checked`, s["mldsa65-valid"], { ...NOT_CHECKED_ALG, signature: support });
  expect(`ML-DSA simulated ${mode}: tampered manifest is not-checked, not bad-signature`, s["mldsa65-tampered"], { ...NOT_CHECKED_ALG, signature: support });
  expect(`ML-DSA simulated ${mode}: Ed25519 unaffected`, s["valid-v7-warm"], { outcome: "verified", signature: "valid" });
}
const thrown = simulate("verify-throws-ed25519");
expect("crypto throws while verifying Ed25519: not-checked, not bad-signature", thrown["valid-v7-warm"], { outcome: "not-checked", reason: "verifier-error", rollback_reason: "verifier-error", signature: "runtime-error", alg: "Ed25519" });

// ── DNS lookup failures stay inside the pure-function boundary ───────────────────────────────────
const DNS_FAILED = { outcome: "not-checked", reason: "dns-lookup-failed", rollback: "not-checked", rollback_reason: "dns-lookup-failed", binding: "unchecked", signature: "not-reached" };
const lookups = [
  ["throws", () => { throw new Error("SERVFAIL"); }],
  ["returns a promise", async () => [RECORD]],
  ["returns a non-string", () => [42]],
  ["returns a string, not a list", () => RECORD],
  ["map value is not a list", { [`s1._x402key.${HOST}`]: RECORD }],
  ["dns is null", null],
];
for (const [name, dns] of lookups) {
  let res;
  try { res = run({ dns }); } catch (e) { res = { outcome: `threw ${e.message}` }; }
  expect(`dns: lookup ${name}`, res, DNS_FAILED);
}
expect("dns: failed lookup passes a #4524 result through (rule 4)", run({ dns: () => { throw new Error("timeout"); }, p: "verified" }), { outcome: "not-checked", binding: "verified" });
expect("dns: a name with no records is still no-key-record", run({ dns: () => null }), { outcome: "not-checked", reason: "no-key-record" });
// A lookup that returns a promise: same result, and a rejection of that promise never goes unhandled.
// Each case runs in its own process; exit code 3 means an unhandled rejection reached the process.
function dnsPromiseChild(mode) {
  const r = spawnSync(process.execPath, [here, "--dns-promise", mode, ...(implPath ? ["--impl", implPath] : [])], { encoding: "utf8" });
  let out;
  try { out = JSON.parse(r.stdout.trim().split("\n").pop()); } catch { out = { error: (r.stderr || r.stdout).slice(0, 300) }; }
  return { ...out, status: r.status };
}
const DNS_PROMISE = { outcome: "not-checked", reason: "dns-lookup-failed", rollback_reason: "dns-lookup-failed", binding: "unchecked", unhandled: 0, status: 0 };
for (const mode of ["resolve", "reject", "async-throw", "late-reject", "map-value-rejects", "thenable-rejects"]) {
  expect(`dns: lookup promise (${mode}) is dns-lookup-failed, no unhandled rejection, exit 0`, dnsPromiseChild(mode), DNS_PROMISE);
}
expect("dns: the unhandled-rejection probe itself works (control)", dnsPromiseChild("control"), { unhandled: 1, status: 3 });

// ── Nesting: counted in containers, root included; empty and non-empty share the limit ──────────
const nest = (n, inner) => (n === 0 ? inner : [nest(n - 1, inner)]);
expect("nesting: 32 containers (root + 31 arrays, empty innermost)", run({ manifest: signed({ x: nest(30, []) }) }), VERIFIED);
expect("nesting: 32 containers (root + 31 arrays, number innermost)", run({ manifest: signed({ x: nest(31, 0) }) }), VERIFIED);
expect("nesting: 33 containers (empty innermost)", run({ manifest: signed({ x: nest(31, []) }) }), MALFORMED_JSON);
expect("nesting: 33 containers (number innermost)", run({ manifest: signed({ x: nest(32, 0) }) }), MALFORMED_JSON);
const bare = (n, inner = "") => `${"[".repeat(n)}${inner}${"]".repeat(n)}`;
expect("nesting: 32 bare arrays parse (then fail the schema)", run({ text: bare(32) }), { outcome: "refused-malformed", reason: "schema" });
expect("nesting: 32 bare arrays with a number parse", run({ text: bare(32, "0") }), { outcome: "refused-malformed", reason: "schema" });
expect("nesting: 33 bare arrays do not", run({ text: bare(33) }), MALFORMED_JSON);
expect("nesting: 33 bare arrays with a number do not", run({ text: bare(33, "0") }), MALFORMED_JSON);
expect("nesting: very deep input does not overflow the stack", run({ text: bare(30000) }), MALFORMED_JSON);

// ── Reported fields: alg on every path after the schema, issued_at, wallet_sig ───────────────────
expect("fields: verified", run(), { alg: "Ed25519", signature: "valid", issued_at: "2026-11-17T00:00:00Z", wallet_sig: "absent", sequence: 7, origin: `https://${HOST}` });
expect("fields: wallet_sig present is reported, not verified", run({ manifest: withAsset(USDC_BASE, { wallet_sig: "0xabc" }) }), { outcome: "verified", wallet_sig: "present-not-verified" });
expect("fields: wallet_sig does not decide the outcome", run({ manifest: withAsset(USDC_BASE, { wallet_sig: "garbage" }) }), VERIFIED);
const tampered = { ...signed(), sequence: 8 };
expect("fields: bad signature keeps alg", run({ manifest: tampered }), { outcome: "refused-signature", reason: "bad-signature", alg: "Ed25519", signature: "invalid", issued_at: "2026-11-17T00:00:00Z", sequence: null });
expect("fields: alg mismatch keeps alg", run({ dns: { [`s1._x402key.${HOST}`]: [RECORD.replace("alg=Ed25519", "alg=ML-DSA-65")] } }), { reason: "alg-mismatch", alg: "Ed25519", signature: "invalid" });
expect("fields: unknown alg is reported", run({ manifest: signed({ alg: "RSA-PSS" }) }), { outcome: "not-checked", reason: "unsupported-alg", alg: "RSA-PSS", signature: "unsupported-alg" });
expect("fields: no key record leaves the signature unchecked", run({ dns: {} }), { reason: "no-key-record", alg: "Ed25519", signature: "not-reached" });
expect("fields: rollback refusal keeps alg and no sequence", run({ client: { highest_seen: 9, pinned_floor: null } }), { outcome: "refused-rollback", alg: "Ed25519", signature: "valid", sequence: null });
expect("fields: malformed body has no alg", run({ text: "{" }), { outcome: "refused-malformed", alg: null, signature: "not-reached", issued_at: null });
expect("fields: excluded keeps the sequence for nextClientState", run({ request: { payTo: "0x0000000000000000000000000000000000000001" } }), { outcome: "excluded", sequence: 7, wallet_sig: null });

// ── JCS key order is UTF-16 code units, not code points ──────────────────────────────────────────
expect("jcs: member names sorted by UTF-16 code units", run({ manifest: signed({ "\uFB33": 1, [String.fromCodePoint(0x1f600)]: 2, "a": 3 }) }), VERIFIED);

console.log(`${count - failures}/${count} regression checks pass`);
process.exit(failures ? 1 : 0);
