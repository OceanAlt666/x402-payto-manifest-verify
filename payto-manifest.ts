// SPDX-License-Identifier: MIT
// Copyright (c) 2026 OceanAlt

/**
 * Verifier for the x402 signed payout manifest with sequence floor, the profile proposed in
 * https://github.com/x402-foundation/x402/issues/4564 (PROPOSAL.md and conformance vectors at
 * https://github.com/johnInarti/x402-payto-manifest-vectors, release v1.4.0).
 *
 * Pure function: no network, no storage, no clock. The caller fetches the manifest body, resolves the TXT
 * records, loads the client state for the paying identity and origin, and persists nextClientState(), merged
 * with the stored state by mergeClientState(), before it signs a payment (PROPOSAL.md, "Client state").
 *
 * Only Node's built-in crypto is used. Node's documentation lists ML-DSA keys and signatures from v24.6.0,
 * but support is decided at run time by a known-answer self-test, not by the version number. Where ML-DSA-65
 * cannot be verified, the result is not-checked / unsupported-alg (step 5): never verified and never refused.
 *
 * Behaviour beyond what the vectors pin (client-state validation, asset comparison, noncharacters, trailing
 * dots, DNS lookup failures, nesting limit, extra result fields) is listed in README.md.
 */
import { createHash, createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";

// ── Constants from PROPOSAL.md ───────────────────────────────────────────────────────────────────
export const PAYTO_MANIFEST_PATH = "/.well-known/x402-payto-manifest.json";
export const PAYTO_MANIFEST_MAX_BYTES = 65536;
const DOMAIN_SEP = "x402-payto-manifest:v1\n";
const MAX_SAFE = Number.MAX_SAFE_INTEGER; // 2^53 - 1
/** Nesting limit, counted in containers (objects and arrays), the root included. PROPOSAL.md sets none;
 *  this is an implementation choice. A v1 manifest needs 3. */
export const MAX_NESTING = 32;
const KEY_LEN: Record<string, number> = { "Ed25519": 32, "ML-DSA-65": 1952 };
const SIG_LEN: Record<string, number> = { "Ed25519": 64, "ML-DSA-65": 3309 };
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const MLDSA65_SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");

// ── Public types ─────────────────────────────────────────────────────────────────────────────────
export type ManifestOutcome =
  | "verified" | "not-checked-cold-floor" | "binding-mismatch" | "refused-rollback" | "excluded" | "not-listed"
  | "refused-signature" | "refused-origin" | "refused-malformed" | "not-checked" | "absent"
  /** Not in PROPOSAL.md: the caller's stored client state is damaged. Stop automatic payment for this origin
   *  and restore the state; do not reset it. See README.md. */
  | "client-state-invalid";
/** #4524 vocabulary. */
export type Binding4524 = "verified" | "mismatch" | "malformed" | "absent" | "unchecked";
export type RollbackStatus = "checked" | "not-checked-cold-floor" | "refused" | "not-checked";
export type Freshness = "warm" | "pinned" | "dns-only";
/** What happened to the manifest signature. */
export type SignatureStatus =
  | "valid" //               verified with the key from the DNS record
  | "invalid" //             step 7 refused it: alg-mismatch, key-hash-mismatch, bad-key or bad-signature
  | "unsupported-alg" //     alg is neither Ed25519 nor ML-DSA-65
  | "runtime-unsupported" // ML-DSA-65, but this runtime's crypto does not provide it
  | "runtime-error" //       the runtime's crypto threw or failed its self-test; nothing was concluded
  | "not-reached"; //        the verifier stopped before step 5
/** wallet_sig on the entry that matched payTo. This verifier reports it and never verifies it (README.md). */
export type WalletSigStatus = "absent" | "present-not-verified";
/** Properties of the resource URL that the profile does not decide on, reported for the caller's policy. */
export type ResourceFlag = "not-https" | "credentials-in-url" | "host-trailing-dot";

export type ManifestClientState = {
  /** Highest sequence this client has verified for the origin. null (or omitted) = none.
   *  Otherwise it must be an integer in 0..2^53-1; anything else gives client-state-invalid. */
  highest_seen: number | null;
  /** Floor obtained independently of the origin (config, witness, out of band). Same rules as highest_seen. */
  pinned_floor: number | null;
};

export type ManifestRequest = {
  /** URL of the paid resource (where the 402 came from). */
  resource: string;
  /** CAIP-2 network from the 402. */
  network: string;
  payTo: string;
  /** CAIP-19 asset from the 402. Omitted or null means the 402 named no asset. */
  asset?: string | null;
};

/**
 * TXT records: owner name -> strings at that name, each already joined from its character strings.
 * A function must be synchronous: return the strings, [] or null when the name has no TXT records, and throw
 * when the lookup itself failed (SERVFAIL, timeout). A name missing from a map has no TXT records.
 * A promise (or other thenable), returned by the function or found in the map, is a failed lookup: the result
 * is not-checked / dns-lookup-failed, and the verifier attaches a handler so that its rejection is never
 * unhandled. Resolve the records first and pass the strings.
 */
export type TxtLookup =
  | Readonly<Record<string, readonly string[]>>
  | ((name: string) => readonly string[] | null | undefined);

export type ManifestInput = {
  request: ManifestRequest;
  /** Body of /.well-known/x402-payto-manifest.json, decoded as UTF-8; null or undefined = 404, no manifest. */
  manifest_text: string | null | undefined;
  dns: TxtLookup;
  /** State stored under the paying identity and resourceOrigin(request.resource).origin. Must be a plain
   *  record (prototype Object.prototype or null); anything else gives client-state-invalid. */
  client: ManifestClientState;
  /** The caller's own #4524 result for the plain payout proof, if it has one. */
  payout_proof_4524?: Binding4524 | null;
};

export type ManifestResult = {
  outcome: ManifestOutcome;
  reason: string | null;
  freshness: Freshness | null;
  binding: Binding4524;
  rollback: RollbackStatus;
  rollback_reason: string | null;
  /** The verified sequence; set only when steps 1 to 8 passed. nextClientState() uses it. */
  sequence: number | null;
  /** The manifest's alg once the v1 schema has been read, on failure paths too. */
  alg: string | null;
  signature: SignatureStatus;
  /** issued_at as served, once the v1 schema has been read. Reported only, never used for freshness. */
  issued_at: string | null;
  /** wallet_sig of the entry that matched payTo; null when no entry matched. */
  wallet_sig: WalletSigStatus | null;
  /** Origin of the resource URL, the key for client state. null when the URL is unusable or ambiguous. */
  origin: string | null;
  resource_flags: ResourceFlag[];
};

// ── Resource origin: one normalisation for step 4 and for the client-state key ───────────────────
/**
 * Origin of a resource URL under PROPOSAL.md's rule (scheme, host and port, lowercase, default port omitted),
 * using the WHATWG URL serialization, so an IDN host is in its ASCII (punycode) form. Returns null for a URL
 * that does not parse or has no tuple origin. A host ending in "." is flagged and has origin null: the profile
 * gives it no meaning, so the first version refuses it rather than guess.
 */
export function resourceOrigin(resource: unknown): { origin: string | null; host: string; flags: ResourceFlag[] } | null {
  if (typeof resource !== "string") return null;
  let u: URL;
  try { u = new URL(resource); } catch { return null; }
  if (u.origin === "null") return null;
  const flags: ResourceFlag[] = [];
  if (u.protocol !== "https:") flags.push("not-https");
  if (u.username !== "" || u.password !== "") flags.push("credentials-in-url");
  const host = asciiLower(u.hostname);
  if (host.endsWith(".")) flags.push("host-trailing-dot");
  return { origin: flags.includes("host-trailing-dot") ? null : asciiLower(u.origin), host, flags };
}

// ── Client state ─────────────────────────────────────────────────────────────────────────────────
const isFloor = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
type ReadState = { ok: true; highest_seen: number | null; pinned_floor: number | null } | { ok: false; reason: string };
/** A plain record: not an array, function, Date, Map, promise, class instance or the like. */
function isRecord(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}
/** The state must be a plain record. In it, each field (own properties only) is null or omitted = no value,
 *  0..2^53-1 = a value (0 included), anything else = damaged. */
function readClientState(client: unknown): ReadState {
  if (client === null || client === undefined) return { ok: false, reason: "client-state-missing" };
  if (!isRecord(client)) return { ok: false, reason: "client-state-not-record" };
  const c = client;
  const read = (k: string): number | null | undefined => {
    const v = Object.prototype.hasOwnProperty.call(c, k) ? c[k] : undefined;
    if (v === null || v === undefined) return null;
    return isFloor(v) ? v + 0 : undefined; // + 0 turns -0 into 0
  };
  const highest_seen = read("highest_seen");
  if (highest_seen === undefined) return { ok: false, reason: "highest-seen-invalid" };
  const pinned_floor = read("pinned_floor");
  if (pinned_floor === undefined) return { ok: false, reason: "pinned-floor-invalid" };
  return { ok: true, highest_seen, pinned_floor };
}

// ── ML-DSA-65 capability: a known-answer self-test, run once and cached ───────────────────────────
type CryptoSupport = "supported" | "runtime-unsupported" | "runtime-error";
let mlDsaSupport: CryptoSupport | undefined;

function isUnsupportedError(e: unknown): boolean {
  const code = typeof e === "object" && e !== null ? (e as { code?: unknown }).code : undefined;
  if (code === "ERR_OSSL_EVP_UNSUPPORTED_ALGORITHM" || code === "ERR_OSSL_UNSUPPORTED") return true;
  return e instanceof Error && /unsupported/i.test(e.message);
}

function selfTestMlDsa65(): CryptoSupport {
  const pub = Buffer.from(MLDSA65_SELFTEST.pub, "base64url");
  const msg = Buffer.from(MLDSA65_SELFTEST.message(MLDSA65_SELFTEST.pub), "utf8");
  const sig = Buffer.from(MLDSA65_SELFTEST.sig, "base64url");
  let key: KeyObject;
  try {
    key = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI_PREFIX, pub]), format: "der", type: "spki" });
  } catch (e) {
    return isUnsupportedError(e) ? "runtime-unsupported" : "runtime-error";
  }
  if ((key.asymmetricKeyType as string | undefined) !== "ml-dsa-65") return "runtime-unsupported";
  try {
    if (cryptoVerify(null, msg, key, sig) !== true) return "runtime-error";
    const altered = Buffer.from(msg);
    altered[altered.length - 1] ^= 1;
    return cryptoVerify(null, altered, key, sig) === false ? "supported" : "runtime-error";
  } catch (e) {
    return isUnsupportedError(e) ? "runtime-unsupported" : "runtime-error";
  }
}

/** ML-DSA-65 status of this runtime's built-in crypto, from a known-answer self-test (cached). */
export function mlDsa65Support(): CryptoSupport {
  if (mlDsaSupport === undefined) mlDsaSupport = selfTestMlDsa65();
  return mlDsaSupport;
}
export function mlDsa65Supported(): boolean {
  return mlDsa65Support() === "supported";
}
function algSupport(alg: string): "supported" | "unsupported-alg" | "runtime-unsupported" | "runtime-error" {
  if (alg === "Ed25519") return "supported";
  if (alg === "ML-DSA-65") return mlDsa65Support();
  return "unsupported-alg";
}

// ── Strict JSON (RFC 8259 + I-JSON, RFC 7493 §2.1): numbers keep their lexeme ────────────────────────
class Malformed extends Error {
  reason: string;
  constructor(reason: string) { super(reason); this.reason = reason; }
}
class Num {
  lexeme: string;
  constructor(lexeme: string) { this.lexeme = lexeme; }
}
type JVal = null | boolean | string | Num | JVal[] | JObj;
type JObj = { [k: string]: JVal };

/** I-JSON §2.1: no lone surrogates and no noncharacters (U+FDD0..U+FDEF, U+xFFFE and U+xFFFF on every plane).
 *  Checked on the decoded string, so escaped and literal forms are treated alike. */
function hasForbiddenCodePoint(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    let cp = c;
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (d < 0xdc00 || d > 0xdfff) return true;
      cp = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
    if ((cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe) return true;
  }
  return false;
}

const NUMBER_RE = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const HEX4 = /^[0-9a-fA-F]{4}$/;
const ESCAPES: Record<string, string> = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };

/** Syntax first, then duplicates: a syntax error is invalid-json even if the text also has a duplicate key. */
function parseStrict(t: string): JVal {
  let i = 0;
  let duplicate = false;
  const fail = (): never => { throw new Malformed("invalid-json"); };
  const ws = () => {
    while (i < t.length) {
      const c = t.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++; else break;
    }
  };
  const str = (): string => {
    if (t[i] !== '"') fail();
    i++;
    let out = "";
    let run = i;
    for (;;) {
      if (i >= t.length) fail();
      const c = t.charCodeAt(i);
      if (c === 0x22) { out += t.slice(run, i); i++; break; }
      if (c < 0x20) fail();
      if (c !== 0x5c) { i++; continue; }
      out += t.slice(run, i);
      i++;
      if (i >= t.length) fail();
      const e = t[i++];
      if (e === "u") {
        const h = t.slice(i, i + 4);
        if (!HEX4.test(h)) fail();
        out += String.fromCharCode(parseInt(h, 16));
        i += 4;
      } else if (Object.prototype.hasOwnProperty.call(ESCAPES, e)) {
        out += ESCAPES[e];
      } else fail();
      run = i;
    }
    if (hasForbiddenCodePoint(out)) fail();
    return out;
  };
  // depth = number of containers already open around this value
  const val = (depth: number): JVal => {
    ws();
    const c = t[i];
    if ((c === "{" || c === "[") && depth >= MAX_NESTING) fail();
    if (c === "{") {
      i++;
      const o: JObj = Object.create(null);
      ws();
      if (t[i] === "}") { i++; return o; }
      for (;;) {
        ws();
        const k = str();
        ws();
        if (t[i] !== ":") fail();
        i++;
        if (Object.prototype.hasOwnProperty.call(o, k)) duplicate = true;
        o[k] = val(depth + 1);
        ws();
        if (t[i] === ",") { i++; continue; }
        if (t[i] === "}") { i++; return o; }
        fail();
      }
    }
    if (c === "[") {
      i++;
      const a: JVal[] = [];
      ws();
      if (t[i] === "]") { i++; return a; }
      for (;;) {
        a.push(val(depth + 1));
        ws();
        if (t[i] === ",") { i++; continue; }
        if (t[i] === "]") { i++; return a; }
        fail();
      }
    }
    if (c === '"') return str();
    if (t.startsWith("true", i)) { i += 4; return true; }
    if (t.startsWith("false", i)) { i += 5; return false; }
    if (t.startsWith("null", i)) { i += 4; return null; }
    NUMBER_RE.lastIndex = i;
    const m = NUMBER_RE.exec(t);
    if (!m) return fail();
    i += m[0].length;
    return new Num(m[0]);
  };
  const v = val(0);
  ws();
  if (i !== t.length) fail();
  if (duplicate) throw new Malformed("duplicate-key");
  return v;
}

/**
 * RFC 8785 (JCS) serialization, valid only for values that parseStrict() returned and the v1 checks accepted:
 * strings free of lone surrogates, numbers whose lexeme is an unsigned integer in 0..2^53-1 without leading
 * zeros (so the lexeme is already the JCS form), booleans, null, arrays and objects. It is not a general JCS
 * implementation and is not exported.
 */
function jcs(v: JVal): string {
  if (v instanceof Num) return v.lexeme;
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  const keys = Object.keys(v).sort(); // UTF-16 code unit order (RFC 8785 §3.2.3)
  return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
}

/** Signing input: UTF-8("x402-payto-manifest:v1\n") || JCS(manifest without "sig"). */
function signingInput(doc: JObj): Buffer {
  const body: JObj = Object.create(null);
  for (const k of Object.keys(doc)) if (k !== "sig") body[k] = doc[k];
  return Buffer.from(DOMAIN_SEP + jcs(body), "utf8");
}

// ── v1 schema ────────────────────────────────────────────────────────────────────────────────────
const UINT_RE = /^(?:0|[1-9][0-9]*)$/;
/** An integer written without sign, fraction or exponent, in 0..2^53-1. (At most 16 digits, so Number() is exact
 *  enough that anything above 2^53-1 compares above it.) */
function isUint(v: unknown): v is Num {
  return v instanceof Num && UINT_RE.test(v.lexeme) && v.lexeme.length <= 16 && Number(v.lexeme) <= MAX_SAFE;
}
const isObj = (v: unknown): v is JObj => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof Num);
const isStr = (v: unknown): v is string => typeof v === "string";
const has = (o: JObj, k: string) => Object.prototype.hasOwnProperty.call(o, k);

function allNumbersUint(v: JVal): boolean {
  if (v instanceof Num) return isUint(v);
  if (Array.isArray(v)) return v.every(allNumbersUint);
  if (isObj(v)) return Object.keys(v).every((k) => allNumbersUint(v[k]));
  return true;
}

const CAIP2_RE = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/;
const RFC3339Z_RE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?Z$/;
function isRfc3339Utc(s: string): boolean {
  const m = RFC3339Z_RE.exec(s);
  if (!m) return false;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number);
  if (mo < 1 || mo > 12) return false;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  return d >= 1 && d <= dim && h <= 23 && mi <= 59 && se <= 60;
}

type Entry = { network: string; address: string; asset?: string; wallet_sig: boolean };
type ManifestV1 = {
  origin: string; sequence: number; issued_at: string; complete: boolean; entries: Entry[];
  alg: string; kid: string; sig: string; pub?: string;
};
function checkSchemaV1(m: JObj): ManifestV1 | null {
  if (!allNumbersUint(m)) return null;
  const { origin, sequence, issued_at, complete, entries, alg, kid, sig, pub } = m;
  if (!isStr(origin) || !isUint(sequence) || !isStr(issued_at) || !isRfc3339Utc(issued_at)) return null;
  if (typeof complete !== "boolean" || !Array.isArray(entries) || entries.length < 1 || entries.length > 256) return null;
  if (!isStr(alg) || !isStr(kid) || !isStr(sig) || (has(m, "pub") && !isStr(pub))) return null;
  const out: Entry[] = [];
  for (const e of entries) {
    if (!isObj(e)) return null;
    const { network, address, asset, wallet_sig } = e;
    if (!isStr(network) || !CAIP2_RE.test(network)) return null;
    // 128 characters: the limit the reference verifiers use; PROPOSAL.md only says "compared in full".
    if (!isStr(address) || address.length < 1 || address.length > 128) return null;
    if (has(e, "asset") && !isStr(asset)) return null;
    if (has(e, "wallet_sig") && !isStr(wallet_sig)) return null;
    out.push({ network, address, ...(isStr(asset) ? { asset } : {}), wallet_sig: has(e, "wallet_sig") });
  }
  return {
    origin, sequence: Number(sequence.lexeme), issued_at, complete, entries: out,
    alg, kid, sig, ...(isStr(pub) ? { pub } : {}),
  };
}

// ── Step 6: DNS key record (ABNF in PROPOSAL.md, "Key discovery") ──────────────────────────────────
const TAG_SPEC_RE = /^[ \t]*([A-Za-z][A-Za-z0-9_]*)[ \t]*=[ \t]*((?:[\x21-\x3a\x3c-\x7e]+(?:[ \t]+[\x21-\x3a\x3c-\x7e]+)*)?)[ \t]*$/;
const WSP_ONLY_RE = /^[ \t]*$/;
type KeyRecord = { alg: string; k?: string; h?: string; min: number | null };

export function parseKeyRecord(s: string): KeyRecord | null {
  const parts = s.split(";");
  if (parts.length > 1 && WSP_ONLY_RE.test(parts[parts.length - 1])) parts.pop();
  const f: Record<string, string> = Object.create(null);
  for (const part of parts) {
    const t = TAG_SPEC_RE.exec(part);
    if (!t) return null;
    const name = asciiLower(t[1]);
    if (name in f) return null; // a tag repeated in any case invalidates the record
    f[name] = t[2];
  }
  if (f.v !== "x402key1" || !f.alg) return null;
  if (("k" in f) === ("h" in f)) return null;
  if ("use" in f && !f.use.split(",").map((x) => x.replace(/^[ \t]+|[ \t]+$/g, "")).includes("payto")) return null;
  let min: number | null = null;
  if ("min" in f) {
    if (!UINT_RE.test(f.min) || f.min.length > 16 || Number(f.min) > MAX_SAFE) return null;
    min = Number(f.min);
  }
  return { alg: f.alg, min, ...("k" in f ? { k: f.k } : { h: f.h }) };
}

/** A promise or other thenable. Reading `then` may run a getter, so call this inside a try. */
function isThenable(v: unknown): v is PromiseLike<unknown> {
  return v !== null && (typeof v === "object" || typeof v === "function") && typeof (v as { then?: unknown }).then === "function";
}

/** The caller's lookup is outside our control: a throw, a promise or a non-string value is a failed lookup.
 *  A promise is not awaited; it gets a rejection handler, so that a lookup failing later cannot become an
 *  unhandled rejection in the caller's process. */
function lookupTxt(dns: unknown, name: string): readonly string[] | null {
  try {
    let r: unknown;
    if (typeof dns === "function") r = dns(name);
    else if (dns !== null && typeof dns === "object") r = Object.prototype.hasOwnProperty.call(dns, name) ? (dns as Record<string, unknown>)[name] : undefined;
    else return null;
    if (isThenable(r)) {
      Promise.resolve(r).then(undefined, () => undefined);
      return null;
    }
    if (r === null || r === undefined) return [];
    if (!Array.isArray(r) || !r.every(isStr)) return null;
    return r;
  } catch {
    return null;
  }
}

// ── Step 7: decoding and signature verification ──────────────────────────────────────────────────
const B64U_RE = /^[A-Za-z0-9_-]*$/;
/** Strict base64url without padding: a character outside the alphabet, a length of 1 mod 4 or non-zero
 *  trailing bits make the value undecodable. */
function b64uDecode(s: string): Buffer | null {
  if (!B64U_RE.test(s) || s.length % 4 === 1) return null;
  const b = Buffer.from(s, "base64url");
  return b.toString("base64url") === s ? b : null;
}
const sha256hex = (b: Buffer) => createHash("sha256").update(b).digest("hex");

/** "invalid" covers anything about the presented key or signature; "error" means the runtime threw while
 *  verifying, which says nothing about the manifest. */
function verifySignature(alg: string, pub: Buffer, msg: Buffer, sig: Buffer): "valid" | "invalid" | "error" {
  if (sig.length !== SIG_LEN[alg]) return "invalid";
  const prefix = alg === "Ed25519" ? ED25519_SPKI_PREFIX : MLDSA65_SPKI_PREFIX;
  let key: KeyObject;
  try {
    key = createPublicKey({ key: Buffer.concat([prefix, pub]), format: "der", type: "spki" });
  } catch {
    return "invalid"; // the runtime supports alg (checked at step 5), so these key bytes are the problem
  }
  try {
    return cryptoVerify(null, msg, key, sig) ? "valid" : "invalid"; // ML-DSA-65: empty context (Node's default)
  } catch {
    return "error";
  }
}

// ── Step 10 helpers ──────────────────────────────────────────────────────────────────────────────
const asciiLower = (s: string) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());
const EVM_RE = /^0x[0-9a-fA-F]{40}$/;
function addressEq(network: string, a: string, b: unknown): boolean {
  if (typeof b !== "string") return false;
  if (network.startsWith("eip155:")) return EVM_RE.test(a) && EVM_RE.test(b) && asciiLower(a) === asciiLower(b);
  return a === b;
}

// CAIP-19: chain_id "/" asset_namespace ":" asset_reference [ "/" token_id ]
const CAIP19_RE = /^([-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32})\/([-a-z0-9]{3,8}):([-.%a-zA-Z0-9]{1,128})(?:\/([-.%a-zA-Z0-9]{1,78}))?$/;
/**
 * An entry's asset against the 402's asset (PROPOSAL.md leaves the comparison open).
 * - The 402 must name an asset: omitted or null never matches an entry that has one.
 * - Both must be CAIP-19 whose chain is exactly the entry's network; namespace and token id compare exactly.
 * - The one case-insensitive part: an ERC-20 contract address (eip155 network, namespace erc20, no token id,
 *   reference 0x + 40 hex), where case is only an EIP-55 checksum.
 * - A string that is not CAIP-19 (the empty string included) matches nothing.
 */
function assetEq(network: string, entryAsset: string, reqAsset: unknown): boolean {
  if (typeof reqAsset !== "string") return false;
  const a = CAIP19_RE.exec(entryAsset);
  const b = CAIP19_RE.exec(reqAsset);
  if (!a || !b) return false;
  const [, chainA, nsA, refA, tokenA] = a;
  const [, chainB, nsB, refB, tokenB] = b;
  if (chainA !== network || chainB !== network || nsA !== nsB || tokenA !== tokenB) return false;
  if (network.startsWith("eip155:") && nsA === "erc20" && tokenA === undefined && EVM_RE.test(refA) && EVM_RE.test(refB)) {
    return asciiLower(refA) === asciiLower(refB);
  }
  return refA === refB;
}

const SELECTOR_RE = /^[a-z0-9_-]{1,63}$/;

// ── Main flow ────────────────────────────────────────────────────────────────────────────────────
type Core = Pick<ManifestResult, "outcome" | "reason" | "freshness" | "binding" | "rollback" | "rollback_reason">;
type Extra = Partial<Pick<ManifestResult, "sequence" | "wallet_sig">>;

/** Steps 1 to 10 on the manifest alone, before combining with #4524. */
function verifyManifestOnly(input: ManifestInput): ManifestResult {
  const { request, manifest_text, dns } = input;
  const ro = resourceOrigin(request?.resource);
  let alg: string | null = null;
  let issued_at: string | null = null;
  let signature: SignatureStatus = "not-reached";
  const done = (core: Core, extra: Extra = {}): ManifestResult => ({
    ...core, sequence: extra.sequence ?? null, alg, signature, issued_at, wallet_sig: extra.wallet_sig ?? null,
    origin: ro?.origin ?? null, resource_flags: ro ? [...ro.flags] : [],
  });
  const stop = (outcome: ManifestOutcome, reason: string | null, binding: Binding4524, rollback_reason: string) =>
    done({ outcome, reason, freshness: null, binding, rollback: "not-checked", rollback_reason });
  const unsupported = (reason: string) => stop("not-checked", reason, "unchecked", reason);

  // 0. Client state. A damaged state is not "no state": stop, so a damaged highest_seen cannot become cold or warm.
  const state = readClientState(input.client);
  if (!state.ok) return stop("client-state-invalid", state.reason, "unchecked", "client-state-invalid");

  // 1. No manifest
  if (manifest_text === null || manifest_text === undefined) return stop("absent", null, "absent", "no-manifest");

  // 2. Size (before parsing), strict JSON, an object with an integer v
  let doc: JObj;
  try {
    if (typeof manifest_text !== "string") throw new Malformed("invalid-json");
    if (Buffer.byteLength(manifest_text, "utf8") > PAYTO_MANIFEST_MAX_BYTES) throw new Malformed("too-large");
    const parsed = parseStrict(manifest_text);
    if (!isObj(parsed) || !isUint(parsed.v)) throw new Malformed("schema");
    doc = parsed;
  } catch (e) {
    if (e instanceof Malformed) return stop("refused-malformed", e.reason, "malformed", "malformed");
    throw e;
  }
  // 3. Version before schema: v other than 1 is not-checked, and nothing else is read
  if (Number((doc.v as Num).lexeme) !== 1) return unsupported("unsupported-version");
  const m = checkSchemaV1(doc);
  if (!m) return stop("refused-malformed", "schema", "malformed", "malformed");
  alg = m.alg;
  issued_at = m.issued_at;

  // Steps 8 to 10, reached only after the signature verified at step 7.
  const afterSignature = (dnsMin: number | null): ManifestResult => {
    const seq = m.sequence;
    const refuse = (why: string) =>
      done({ outcome: "refused-rollback", reason: why, freshness: null, binding: "mismatch", rollback: "refused", rollback_reason: why });
    // 8. Rollback: highest_seen, then the independent floor, then DNS min
    if (state.highest_seen !== null && seq < state.highest_seen) return refuse("below-highest-seen");
    if (state.pinned_floor !== null && seq < state.pinned_floor) return refuse("below-pinned-floor");
    if (dnsMin !== null && seq < dnsMin) return refuse("below-dns-min");
    // 9. Freshness
    const freshness: Freshness = state.highest_seen !== null ? "warm" : state.pinned_floor !== null ? "pinned" : "dns-only";
    const cold = freshness === "dns-only";
    const base = { freshness, rollback: (cold ? "not-checked-cold-floor" : "checked") as RollbackStatus, rollback_reason: cold ? "no-independent-floor" : null };
    // 10. Is payTo among the entries for this network?
    const hit = m.entries.find((e) => e.network === request.network && addressEq(e.network, e.address, request.payTo)
      && (e.asset === undefined || assetEq(e.network, e.asset, request.asset)));
    if (hit) {
      return done({ outcome: cold ? "not-checked-cold-floor" : "verified", reason: null, binding: "verified", ...base },
        { sequence: seq, wallet_sig: hit.wallet_sig ? "present-not-verified" : "absent" });
    }
    return m.complete
      ? done({ outcome: "excluded", reason: null, binding: "mismatch", ...base }, { sequence: seq })
      : done({ outcome: "not-listed", reason: null, binding: "absent", ...base }, { sequence: seq });
  };

  // 4. origin and kid must belong to the resource actually requested
  if (!ro || ro.origin === null || m.origin !== ro.origin) return stop("refused-origin", "origin-mismatch", "malformed", "origin-not-verified");
  const kid = asciiLower(m.kid);
  const suffix = `._x402key.${ro.host}`;
  if (kid.endsWith(".") || !kid.endsWith(suffix) || !SELECTOR_RE.test(kid.slice(0, -suffix.length))) {
    return stop("refused-origin", "kid-outside-origin", "malformed", "origin-not-verified");
  }

  // 5. Unsupported algorithm, or a runtime that cannot verify it
  const support = algSupport(m.alg);
  if (support !== "supported") {
    signature = support;
    return unsupported("unsupported-alg");
  }

  // 6. Exactly one valid x402key1 record. Without it, stop: a missing record is not min=0, and the
  //    still-unauthenticated sequence is not compared with highest_seen.
  const txt = lookupTxt(dns, kid);
  if (txt === null) return stop("not-checked", "dns-lookup-failed", "unchecked", "dns-lookup-failed");
  const recs = txt.map(parseKeyRecord).filter((r): r is KeyRecord => r !== null);
  if (recs.length !== 1) return stop("not-checked", "no-key-record", "unchecked", "no-key-record");
  const rec = recs[0];

  // 7. In order: alg mismatch, key hash mismatch, undecodable key or wrong length, bad signature
  const refuseSig = (reason: string) => {
    signature = "invalid";
    return stop("refused-signature", reason, "malformed", "signature-not-verified");
  };
  if (rec.alg !== m.alg) return refuseSig("alg-mismatch");
  let pub: Buffer | null;
  if (rec.k !== undefined) {
    pub = b64uDecode(rec.k);
  } else {
    const h = rec.h ?? "";
    pub = m.pub === undefined ? null : b64uDecode(m.pub);
    if (!/^sha256:[0-9a-fA-F]{64}$/.test(h) || !pub || sha256hex(pub) !== h.slice(7).toLowerCase()) return refuseSig("key-hash-mismatch");
  }
  if (!pub || pub.length !== KEY_LEN[m.alg]) return refuseSig("bad-key");
  const sig = b64uDecode(m.sig);
  if (!sig) return refuseSig("bad-signature");
  const checked = verifySignature(m.alg, pub, signingInput(doc), sig);
  if (checked === "error") {
    signature = "runtime-error";
    return stop("not-checked", "verifier-error", "unchecked", "verifier-error");
  }
  if (checked === "invalid") return refuseSig("bad-signature");
  signature = "valid";
  return afterSignature(rec.min);
}

/**
 * "Combining with #4524":
 *   1) a #4524 mismatch is never lifted (a manifest that verified becomes binding-mismatch);
 *   2) only refused-rollback and excluded add a mismatch;
 *   3) verified and not-checked-cold-floor give verified;
 *   4) every other outcome passes the #4524 result through, or keeps the table's binding without one.
 * client-state-invalid is not a manifest outcome: it keeps binding unchecked (or mismatch under rule 1).
 */
function combine4524(res: ManifestResult, p: Binding4524 | null): ManifestResult {
  const signedOk = res.outcome === "verified" || res.outcome === "not-checked-cold-floor";
  if (p === "mismatch") {
    if (signedOk) res.outcome = "binding-mismatch";
    res.binding = "mismatch";
  } else if (res.outcome === "client-state-invalid") {
    res.binding = "unchecked";
  } else if (res.outcome === "refused-rollback" || res.outcome === "excluded") {
    res.binding = "mismatch";
  } else if (signedOk) {
    res.binding = "verified";
  } else if (p !== null) {
    res.binding = p;
  }
  return res;
}

/** Verifies one fetch of a payout manifest and combines it with the caller's #4524 result. */
export function verifyPaytoManifest(input: ManifestInput): ManifestResult {
  return combine4524(verifyManifestOnly(input), input.payout_proof_4524 ?? null);
}

/**
 * Client state after one fetch. highest_seen rises to the higher value only when steps 1 to 8 passed
 * (result.sequence is set: verified, not-checked-cold-floor, binding-mismatch, excluded, not-listed).
 * Nothing lowers or clears it. A damaged state is returned unchanged, never rebuilt: the caller restores it.
 * The result is relative to the state passed in; when saving, merge it with the state stored at that moment
 * (mergeClientState), since another payment may have raised the floor meanwhile.
 */
export function nextClientState(client: ManifestClientState, result: ManifestResult): ManifestClientState {
  const state = readClientState(client);
  if (!state.ok) return client;
  if (result.sequence === null) return { ...client };
  if (!isFloor(result.sequence)) return { ...client };
  const highest_seen = state.highest_seen === null ? result.sequence : Math.max(state.highest_seen, result.sequence);
  return { ...client, highest_seen };
}

/**
 * The state to save: `stored` is what the store holds now (read inside the same transaction or lock as the
 * write), `next` is what nextClientState() returned for this fetch. Each of highest_seen and pinned_floor
 * becomes the higher of the two, so a save never lowers either, whatever order concurrent payments finish in.
 * Returns null when either state is damaged: save nothing and stop automatic payment for this origin.
 */
export function mergeClientState(stored: ManifestClientState, next: ManifestClientState): ManifestClientState | null {
  const a = readClientState(stored);
  const b = readClientState(next);
  if (!a.ok || !b.ok) return null;
  const max = (x: number | null, y: number | null) => (x === null ? y : y === null ? x : Math.max(x, y));
  return { highest_seen: max(a.highest_seen, b.highest_seen), pinned_floor: max(a.pinned_floor, b.pinned_floor) };
}

// ── ML-DSA-65 known-answer self-test data ────────────────────────────────────────────────────────
// Public key, message and signature of vector "mldsa65-valid" in
// https://github.com/johnInarti/x402-payto-manifest-vectors v1.4.0, vectors/manifest-vectors.json
// (Apache-2.0; key "ml-dsa-65/C", a public test key derived from a published seed; deterministic FIPS 204
// signature with an empty context). The message is that manifest's signing input; the key appears in it as "pub".
const MLDSA65_SELFTEST = {
  message: (pub: string) => DOMAIN_SEP
    + '{"alg":"ML-DSA-65","complete":true,"entries":[{"address":"0x523528dbadea045ab0b2f9b6f21a70150fc40d34",'
    + '"asset":"eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913","network":"eip155:8453"},'
    + '{"address":"Fq8Xr4d9mVb2LkTzWcN7pQh3sYeJ6uRaG5oKiB1nDxEt","network":"solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"}],'
    + '"issued_at":"2026-11-17T00:00:00Z","kid":"pq1._x402key.api.example.com","origin":"https://api.example.com",'
    + `"pub":"${pub}","sequence":7,"v":1}`,
  pub: "uWazd3JKZ8yJgtGGzy00AscCscYBfg4qL4DiCmgu2t_yomcaB_o9U-Pw5qSqFXyBMdZPiLkKp2SZSUfrD8G3CS0-g7P7HFet"
    + "WJokL7wkJ9vBhT7ke97nEEW-se381GutRTx6nv8Xiw-4XsTvvDQULfItnLxVdpfIjj6VeHM9ngVWE15udDVOAPGWn0I_-wtc"
    + "kG6mFWb_u6Ca9qXBN1qmFpMNt1MkCbvUyWgxdy7TQW3hwyXwWbr_KKrgs4pyEmwQ_fq9tLSfvjSQFCQajRiwEPWUwQhgnLGA"
    + "zot6aHLXz4bJkZGPDxVfZ15X5P6ley4nkt18b69P1_xHREh9HOd4eLXybbEPlxfBs3yeOniKzvFy0gEudDwLKKaInKdq5NhD"
    + "t17y6oA3UXaiBLEY79lBi7E7OpbXRxMudXLOLfohH0qAFxazu_Azqw7zJWBZfIQrBo4ZASQkp-6z7BtO5G9fFMBbCVvJe3O9"
    + "qSjnVKXmJtJcTndPhLMkjNkrGL8253-KAt6p6wTT-G9Li20iAeM6XTy-_CWuFOoAQW6t2C0Nmxbxsktd3RfnpsfGT8kCVOuj"
    + "IbE2WoMy0A1yuqwd9Oc_CeThViIcY6XBuQ9OzR-B3cOIdArWTk0pZd1sMv6ZZWuPnvDvICUgz8U6llTp5Es-87qNtQGheRi2"
    + "MrMjpvrDGno91VmW_AUpiUwKFwH0wJKtzaAUSG2bVvFEmnYrDGb8uQ4KuNGdLmtozOheLnmyxeYpWKwVNvXln98o5u_QTwbA"
    + "fNIdIVXFaq130QA-FpQYOKfS9Z3-q2u3uWhMBZ6VWeV9wejo-Q2P-t4XOI7tCjzwn1enOiabD9zL-fefX4U0MXqfR2u8DW_5"
    + "f5xFcRaRdbGKUrJ_Hu8Sc6joSHCLshqV5qLL1sgQX8emMsR9Hw-LLww5Y0_VpXpvwN5zjdPX-H4Lrv3cNdNQh4vQNkY6uoBw"
    + "L-GcIXsciczp-zJJ_BvUgeCD9AZ2dAMhLwXxZir518B89uYW9bNbCJtjBLWeZr6aVFZ83PUkssZDh2_N4Kq0ARHKL9l-OAUC"
    + "lLiB4I8EwC-KG5rAjladiF2HFVXrxnLuIPwn8MYKjwFnJi2RSrzKlaju_UTvk_0QeptWIRjWdavS5iQcxp4YRoTGs7HxuPpj"
    + "5zpIVugkr0SaUlC7XA6gGhAZ52-5rSLjAysMzma9ESDQS9PDO03ejdfaLPkjRVHd1L-Qm9APzEyXX5tP3WjYVlUpgTYrBws2"
    + "7G3_pMxofGJ1cyoGPPI0zxS88nzdPuLyOb1z-P9h3fA7L6xgNXMJxTO3aJr1D5XoHDjcffu2BH77xfPa6h4WobzKSed1D4UH"
    + "9Y5ToXC2qcJkODzgCaplV2Lp9iotSKveJ7yISSUezp-G-hrfw0Zpp3mvN25cliTBB5Y_vVuLkwtwB5D0WVxkA_5wiOgPXSHx"
    + "NmC343-Vm47OAirCV5hy0_XLYILzWYD_dt3xizsWik77Gsv3d6kTIB_BANs4ErV3CVL9ziA4Q-qby1Ynkcu6yrOBzfY-6wzk"
    + "2w7U9gjLKBzjpIeeJurUx_U7DWFXl5IFJyPbcNr07A0TD9ZlS8iMNlI_0UNIq97oEgzgssiLACd4w9t7RzXsMtpB5pMjO7qG"
    + "r9MpSEVfU5_tXBKnTDnKp8iLeRw7cLm3MpGYwtpOGG9CZ7wr7ATJrjA5S2A8Te3lyUbRZEdZ6k6M8w9DeyJxF6kmly6aXCIX"
    + "Dr4GDi3u3Oqn-tWNuQHZjsYwEag3dAeZQzzHYE2Q9tixjIC3lutfGl6YtmniPL1sptc2j4Zgr-ibUZhNKXuCMTJ2aVoLI7xd"
    + "KaY-rEr2fha1Px5qIvQqq4Y8H6UZ53tvXJowNz_HF0vT_iOKI_Pt2WnJVDilE8oS_kFqvd57XOwOXq9ACCOmWvJeaD5lgGHG"
    + "ZFCo_4wLiqxboyNWP6BKIYAi4prI7lDhh-lownfiEQrTktaN6YHBZ1g4aPr7H5WRKwrs69d7jNCbUv0XnsBJtHn3moAD60dH"
    + "Tx8NKogloC6Z8mbsr9YWHTwTTtGDz5_LEpDsWYVnyPK1Ztt24PCOkBhe7_5igdNy7S0eW14MHVbu_tKFsilbMHsKrQsJrlWC"
    + "p1QVEDVll5pWAjRrKKU_Os0CruYqA7SWqX8Rg1fu-MKQ4NaL_xFiuXmzXyZOGyNfSw56yS1yY6x9ulc8xLJmKEPoQM1BD6IV"
    + "44M0SoqjxSkedlVeUXKxoOlTUJHiGh9VX6S8l37DgLu5cQ4vjBeo6UeePC_R7u45L-lrdVXZihU-E9Oc-1dDD9oM2lhAyaJF"
    + "hviJ83l9KI0-CRzBVFhp_A1qqy8rPnK2v5eCX1Efpv5GVlqmSc4rA0TxFceax91vnHmM-n_T__D8oFZzawhEWMmj3AAYIG0X"
    + "UKdYLJDDCFoGUvOxybtmd6eUHN1Nxtmen3IscAb-eIyn66e2o30ZtrJhzE1-fXIvSsMs98Jw-xjWfY1BntaheydEpTlEjLaY"
    + "m7rKeNIYbG_X5VzRndrrZLt8AdS60tYu4I2Kb4w4I7UmqLWw3iQijPUS6xId0gwTVsgFdp2xtjVEKu9h8G4Bpqb7RKWEhLSB"
    + "bSoUgSbanfc",
  sig: "QN1o3WL6gaHfYPXy2MMOV_vgSXqBw87X2WM9g0SIHDaIHur6o0YZa3yeCEU__WXxcLQyVP1fJUbD3Wq3LpOmtH_6bi9vX4LD"
    + "ZMdV3vK4zoGjq0PQLrt6Tfx5aiaFxtZrDNqbK1BtgXD4UMgJJ-SeN1bWbEYGZ6TZHSLE4vLYXAZXbzYcdbG1a8BJKN3DNsBC"
    + "d--NO77dmEEChHgHPX1V12f2lKGLDJxKZaPZpV36wg5BiBMUuwBVWltrd1sia1hidDHFRLsypQxS-FfI0K_a-7U2DxszzGfm"
    + "bfy2uegxh_XDgY2H83tXt4Yz1jt0uWQ4dSHoAHnQgLpHmz_v8SEQVD1xchQ4hHxKFmrE0o0ECv-a-Cmq0tK8JtdXV4DzuDa2"
    + "KvVx4Mz8ehOH7-TLZZcej1eD6Z_uIn0KZV8iuRDgm0fPk71SLKswxaQrPHhCMcgYSPwAKc9PlClAGnyGA-59F9PdUjrdu9EZ"
    + "KZAdRmlMQ23y-Hn_yStYKiKK_yM0F6n9lkBdGe9Y9CiIktxVqxj7ORtduZLtblM1Hpx1BPceEmUArm4W5Ytz74DobU8otm-4"
    + "HgqStGx-zNXI4tBaMOG9EA2cvipYJSR1MsmIlEgbiyabtv1ST4YR-KltNNGfZdHiA34rdFrUDitWiuycUWRf2BYpCbjXs-ep"
    + "n3ifpuYMMeNqtZ4lv9t6RL1SgZX4JxcgRQGTZTowp9Q46_Cc2iQXYpDcpPhZ2M_GhDagpk8GdYa2-aYLWIvc1SHQqBOP5zkQ"
    + "AE8Q6n0No0x-Jwmm4xJt9E6F6GlGIj7SfcJ50q16REAuPo1SGas0FfgNc7xcIbJYMvhvvIMAkbqPEZW1hhRbSp9nBjYhajGe"
    + "8YvBpNBN6HkRIQgPFbpuvqWrMMQJHbD9dGptJT69_ySSfTjqtAM-mRduJ6FjKLWJmB9yGDr2vrLDy0ZngwqpfFVW9f-qvVI9"
    + "KOIQVQGAo65LfWF5z5Bh8vjefh8zIyMRMWQ7IAVtgxxXdVjpsI4YXtQim_-of920qzBcrjMBwJVAx5T5JncNRaOcKoI6hBJ-"
    + "t-1t7u1_yVvQWylC1F_KcEHgtlDIUwyOIGUibs694MytBM1PoQISPx5qypu_Kwpjf9HnqGa4HaEORbWcy5f3AkG6pDuYTu7L"
    + "I5kx49NfJtli0QNrNq6uVb82wfgmEU1ht_xUAO2_BrG5_tm1GE_6IPszpTb6fEEohMCqCNutKt9kQKEZYeI_xOxWroKqcdZj"
    + "N7yBkdP8rFi91pQOmr7UqLhJP1B_zrEaVaIdhN6QisuZPJO9CArPjYmXIniZRCIDFshENNt-4VqO14Jcg36W2BwUhDq8TPHp"
    + "h82_ZBYE6sIYC6o9_Nq4G7UmpnuR6XvlzNWDB67xNcOFsLPLLwkWfSAuyLl6M4rvD5Nf7bHJu88LaUfuZm7-mf3oUvqID8vq"
    + "rPqmg8Ud02GWHpFPWUPRVrPHJzIOU6MfQQuvM1GRGzot8hrT4Y66NI2PCuYpb0_LkrVA7wTbWG9sqikfnGea-K4nvjKNVRKM"
    + "lOXmZurYEg6Y_22whO581HotTvyxdZFNk_eHhP2PhbI5YsNSHIz8ncKP-ewp_3leDP4fQ9ZOEJJQIVu8OAO7flZ-NGZgr2M0"
    + "EAO5UTk04ns65VzXwJG9oai5kTs7Ejm4KS6YwxWlezQ3jcXnD4x2YbrXphgJhHR0eWOVApQiZUISCnKprE5u0nzuJ2KIR_q3"
    + "KMjk6gX4mcgG1TD5h-aZjBNppjaCVrE5TZ1XHTifqYxPV2Nygjcwg0PMTkov71SMF5fS14o9Q5WUptQFVomWY9EJU6yEAkvs"
    + "Fmnivp08e0Hp45ztBuQZ5-2xEIAH-s1fQVRTIlXYLHdSQuqJBePjXF_EmZa2n3w2_33yXtiV8r3qVAvNfR0PdqKiiMZBZfWi"
    + "joNaQv-6wq4fZKHfWiNAFfoWevf_uy87WOMtHxVFyawbKda500bwepcTqAMGadlRig3Uf02MI068oUuqsgz1pq6IDyjmfniN"
    + "9elzH2xhi1GAp5ucR8ctuFesjTdS2prFfBgXFD9BSgjM__zzr0slmqPe8zeiY3psUm0QwHy6UXr22VwJuySKTAXQ5wZG3ymi"
    + "c7NKKXdQHLYxsjO9dI2T6Kh216CF0aiuGHDVcoWmT0yHwmYwI0eO6Uip0a58nqGo8mgHKYXdAs3Fpr40CspagSyEI8DF9m9r"
    + "_nPh2LInf5BcyqHU9WLc6lizkeFeR6c3PCTqdOI87Wkb5fP145TIbxKbKknHbqZC6qzA1KWKBCKsKVgLQ-aeIZYRtIr78Yfk"
    + "mx0DKsHaRVJOIBoHp-kGCfX3lwvDYTvPYlIYsbDgqJIxMK3eSytJnSPvcyBdn95MmupiuI6J5RUZDNUYnKQSgk7MRYPqv_gj"
    + "rkonoLSai1aQ1Oc35c9ksI-ZOkdvjnkGMLTp9Sc2JVRMjklObim3KvaJPOcDFgKJyHfp_3z8dllfPgoifJKvthpR_e15w4rG"
    + "WSUIyDKF4XmZXJH18b4Qum7miguUUd6SaT1JtervHBwHxONzcuxe9zCSljpnbpDuQiUPxs5aHXndfrogVJOkryJIapiAZdez"
    + "68hpG9TgArReYdYFZGvScJcP2oAyvNc83BDVqejZ7lTP0S8XFQzDoYNdrZay9OObOFxDkGNhw1ieXK_8ozzH7TqZ_OCn0HZN"
    + "U93X8PdRKyw33jf2Jv0ZCjeNKkrNlwmgX6oPVgCBPzilk6PDx8jZ5ge2QPxNAxzjbAWdlUCgxkrqEt80eSMOzYDLYbTyXQe9"
    + "kksknbgoyffcPGLly0oCy20xOn1rY870HGHX00JeWl7qWwW9swE0Uc2TFPe-89XhvlAM_dFd5KLlHwbtsfHb00Des60GHUp1"
    + "m-iFKCCHmyABokK_FpBz9hpg9Cpeh_KHMGqhVjPt659G6AF_WfleH7-7H-SKqMxV046vI8nx5xvql8zdgVq1EwJzOtUhkAPY"
    + "eTPIe59ak3usr4feK88S_9fiADB97z7w7aWSEpPpmgJJmuiocc5CoOP5m3FoVvNQBS31_IJop_YDNt_aptxURkVcZ_0jmpoi"
    + "Y3pSD_ySiHaezjTtIXIgwZJ7sORINlIZ6n0QyrrJn4rZOpzK7gkCBhQO9t2z_UXW-L7XqVVn-Cvq2jyP-0N9NrC1zCdbv8QA"
    + "5a68TZuhekF8dxOAzMS2o1caBZ1VvPgK0PK8qHLzxA17y7UEXk_Y7TWnfS_7biFOiCmzF_R0sFUZ5d3IN7jvqDuCCoN4sAz2"
    + "BaBmed7KFOTouTlU8rOW76_E6-JnNEt8YIl1RYbFMMfsg_ub2v7yGwDTwsm9E84QaUI2M6hroYIPf1-cMIkQMCrUJqpsir8M"
    + "gI3whno7iq6jCuMRM2w_yeWA1iR-oB5exb8pQmsTH62SIKn5C6OMm6HQGYyQZFkonHUsu4MXujafFfubr_aInnqFzIYu90bU"
    + "l_WVg8iRgXljgXnn0W255yW19NQce9YMbRHmjm8S3JW5OjtjcFSQliRKwujnxQTp2Ch5lQf90O8epAixit__Dfg7Xu0u8MxC"
    + "CK6RnyddM82H5JeTvyakv0mnJshk68834CVKA28vchdX4bTDxcm7uF8EO-Bq8tcLwSUPDOBtmI_glkHW9xZ8jJrEgTz1fb9m"
    + "YtwwIFslgr3HQzK0dhkJMA3ZjlaJEBiHjwXqwkuDTUwvT2718gDC7UaBA6LjAFZ6TyARUL6zE7NBXVgiwuY9omd8-xNHRxHu"
    + "7zQ_X-BB75h0PeWMlbxcxfWHIai2uOrvTQDhWVX-oUKfnfM90JKObBTQlnZqkSDImgbOSFzUPP9UUU5nrGJzCTihyqR6R5Qy"
    + "OFL24hR9RHw62-xj03coOwEBuUsplJGyang1B_XEOxD2WiO-hQCdwaP2QoKI2PsME7KTyL5cTK50QsI0Lo-xYUrYBn8_KIi8"
    + "Ivb4mfxkOH9whkByYSsGAYy9Fx7alUrJHm0wxh1DvL9iQcFmpBZtwEUXNzm6vLsve8Ig13Bpp3xkz8irxaAm2CKC7uKI8AA7"
    + "yJLqhsfPVc735lpgDAig_16nvQ6RnyTLgbMOUrewJqUpstkuiXKP5ZWv-lTDaoYiGSP_9xvIra9RjSCV5DQkgOfoq4LSmfc5"
    + "PeC0MtAGmT8hibZ_WAUBwrzfsXKy4Patqx7_S4tvhJwNjRZSH-mSqdrDLzLR_eirTnbG-8qwNb5eZoFkap-Qe0qPtauDgo7L"
    + "Lm9KhaRHy-EXNQ9zcqft6BWTv4JY3EyTU3xyf_gwKHGfqKGc4hAy6bjxL5FBNcrIrCL0ZDByx2p44tKvCpK4kr1hFxXNMzrU"
    + "_zAM24FPX6wAJykzR1tt1-ExPmOswtgtbAIrUVrD3-Lk6Rs3UVp5grzsGj1ETFODs7sAAAAAAAAAAAAAAAAACQ8RGiIq",
};
