# x402-payto-manifest-verify

An independent TypeScript verifier for the signed payout manifest with sequence floor proposed in
[x402-foundation/x402#4564](https://github.com/x402-foundation/x402/issues/4564), written from the profile's
PROPOSAL.md and checked against its v1.4.0 conformance vectors
([johnInarti/x402-payto-manifest-vectors](https://github.com/johnInarti/x402-payto-manifest-vectors)).

One file, `payto-manifest.ts`, with no dependencies beyond Node's built-in `crypto`. It is a pure function:
no network, no storage, no clock.

## Run

Node 22.18 or later runs the TypeScript source directly. Nothing to install.

```
node run.mjs              # the 79 conformance vectors (checks the vector file's sha256 first)
node test/regression.mjs  # behaviour the vectors do not pin (below)
node test/mutations.mjs   # known-wrong variants must be caught
```

Version 0.1.1 on Node 25.8.1 (OpenSSL 3.5.5): 79/79 vectors, 250/250 regression checks. On Node 22.23.5
(OpenSSL 3.5.9): 74/79 vectors (the other five need ML-DSA-65; see below) and 235/235 regression checks.
`test/mutations.mjs` applies the seven sabotage modes of the reference verifiers to a temporary copy, and each
fails exactly the cases the reference verifiers record for it (4, 7, 7, 3, 7, 3 and 3). It then undoes, one at a
time, eleven fixes that the vectors do not cover, and the regression suite catches each one. It expects a
runtime with ML-DSA-65: on Node 22 the five ML-DSA-65 vectors fail under every variant, so its counts do not
match.

ML-DSA-65 needs a runtime whose built-in crypto can verify it. Node's documentation lists ML-DSA keys and
signatures from v24.6.0; the verifier does not trust the version number and runs a known-answer self-test
instead. Where the self-test does not pass (Node 22, for example), ML-DSA-65 manifests get
`not-checked` / `unsupported-alg` as step 5 requires, never `verified` and never a refusal, so the vectors that
expect an ML-DSA-65 result are reported as failures by `run.mjs`.

## Use

```ts
import { verifyPaytoManifest, nextClientState, mergeClientState, resourceOrigin } from "./payto-manifest.ts";

const ro = resourceOrigin(resourceUrl);           // the client-state key, same normalisation as step 4
if (ro === null || ro.origin === null) {
  throw new Error("resource has no usable origin; not paying automatically");
}
const key = [payerId, ro.origin];                 // one state per paying identity and origin

// 1. Take an exclusive lock on this key. Hold it until signing is complete.
await locks.withExclusiveLock(key, async () => {
  for (let attempt = 0; attempt < 3; attempt++) {
    // 2. Re-read the latest state under the lock. A failed read throws: no state, no payment.
    //    store.read() returns { found: false } only when the store confirms there is no record, and
    //    { found: true, value, version } otherwise. A record that cannot be parsed also throws.
    const stored = await store.read(key);
    // Start from an empty state only for a confirmed missing record, never after an error.
    const state = stored.found ? stored.value : { highest_seen: null, pinned_floor: null };

    const result = verifyPaytoManifest({
      request: { resource: resourceUrl, network, payTo, asset },   // from the 402; asset as CAIP-19
      manifest_text,                                               // body, or null on 404
      dns: { [kidLowercase]: txtStrings },                         // resolved beforehand, or a synchronous function
      client: state,
      payout_proof_4524,                                           // optional, the caller's #4524 result
    });

    if (result.outcome === "client-state-invalid") {
      // The stored record is damaged. Save nothing and stop automatic payment for this origin.
      throw new Error(`client state damaged (${result.reason}); automatic payment stopped`);
    }
    if (result.outcome === "refused-rollback") {
      // Older than a floor this client has stored (below-highest-seen, below-pinned-floor): decline.
      // below-dns-min: older than the origin's published minimum; do not pay automatically either.
      throw new Error(`payment declined: manifest rolled back (${result.reason})`);
    }

    // 3. Merge. mergeClientState() never lowers a floor.
    const next = mergeClientState(state, nextClientState(state, result));
    if (next === null) throw new Error("client state damaged; automatic payment stopped");

    // 4. Durably commit before signing. A write inside an open transaction is not enough: the call must
    //    return only after the commit. The update is conditional on the version read in step 2
    //    (null: create the record only if it is still missing).
    const committed = await store.commitIfVersion(key, stored.found ? stored.version : null, next);
    if (!committed) continue;                     // the state changed: reload it and verify the manifest again

    // 5. Sign, still holding the lock.
    if (!payable(result)) return;                 // your policy for the other outcomes and for binding
    await signPayment();
    return;
  }
  throw new Error("client state kept changing; automatic payment stopped");
});                                               // 6. The lock is released here, after signing.
```

What stays with the caller:

- Fetch `https://<host>/.well-known/x402-payto-manifest.json` from the exact host of the resource, without
  redirects, and stop at 65,536 bytes. Decode the body as UTF-8 and reject invalid UTF-8.
- Resolve the TXT records at `kid` before the call. The lookup is synchronous: pass a map, or a function that
  returns the strings (`[]` or `null` for no records) and throws if resolution failed. A promise is not
  awaited; it gives `not-checked` / `dns-lookup-failed`.
- Keep one state per paying identity and per origin, the origin as `resourceOrigin()` returns it. If it
  returns `null` or `origin: null`, stop: the profile does not apply and nothing should be paid automatically
  on its strength.
- Keep an exclusive lock for each paying identity and origin. Re-read and verify the latest state under that lock. Durably commit the updated state before signing a payment, and keep the lock until signing is complete. If a conditional update fails, reload the latest state and verify the manifest again. Never sign on the basis of a stale read or an uncommitted state update.
- The order is: lock, read and verify, merge, commit durably, sign, release the lock. Signing inside a
  transaction that has not committed yet is not enough: if the commit then fails, the payment is signed and
  the floor is lost. When saving, combine with the state read under the lock through `mergeClientState()`,
  which never lowers `highest_seen` or `pinned_floor`. Otherwise two payments that both read sequence 5 and
  verified 7 and 6 can save 7, then 6, and move the floor back.
- Start from an empty state only when the store confirms that no record exists for the key. If the read
  fails, or an existing record cannot be read as a state, stop automatic payment for that origin.
- On `client-state-invalid`, stop automatic payment for that origin and save nothing. Restore the state from a
  backup or by hand; never replace it with an empty state.
- On `refused-rollback` with reason `below-highest-seen` or `below-pinned-floor`, the manifest is older than a
  floor this client has already stored: treat it as a decline. `below-dns-min` should not lead to automatic
  payment either.
- Decide what to do with `resource_flags`. The profile does not refuse an `http:` resource or a URL with a user
  name or password; a payment client should accept only `https:` resources without credentials.

## Result

| Field | Meaning |
|---|---|
| `outcome`, `reason`, `freshness`, `binding`, `rollback`, `rollback_reason` | As in PROPOSAL.md's outcomes table, combined with `payout_proof_4524` as in "Combining with #4524". |
| `sequence` | The verified sequence. Set only when steps 1 to 8 passed; `nextClientState()` uses it. |
| `alg` | The manifest's `alg`, once the v1 schema has been read, failures included. |
| `signature` | `valid`, `invalid` (step 7 refused), `unsupported-alg`, `runtime-unsupported`, `runtime-error`, or `not-reached`. |
| `issued_at` | As served, once the schema has been read. Reported only; never used for freshness. |
| `wallet_sig` | For the entry that matched `payTo`: `absent` or `present-not-verified`. `null` when nothing matched. |
| `origin` | The resource origin, the key for client state. |
| `resource_flags` | `not-https`, `credentials-in-url`, `host-trailing-dot`. |

## Behaviour beyond the vectors

PROPOSAL.md leaves these open or does not cover them. Each has cases in `test/regression.mjs`.

1. **Client state.** `highest_seen` and `pinned_floor` must each be `null` (or omitted) or an integer in
   0 to 2^53−1; `0` is a real floor. Anything else (NaN, infinities, negatives, fractions, strings, values past
   2^53−1) gives the extra outcome `client-state-invalid` with `binding: unchecked` (or `mismatch` under rule 1)
   and `rollback: not-checked`. A damaged state is not treated as a cold client: the caller should hold
   automatic payments for that origin until the state is restored, and must not reset it.
   `nextClientState()` returns a damaged state unchanged and ignores a `sequence` that is not such an integer.
   The state itself must be a plain record (prototype `Object.prototype` or `null`), and only its own
   properties are read. `null` or `undefined` gives `client-state-invalid` / `client-state-missing`; an
   array, function, `Date`, `Map`, promise, class instance or any other object gives `client-state-invalid` /
   `client-state-not-record`, never a cold client. `mergeClientState(stored, next)` takes the higher of each
   floor and returns `null` if either state is damaged.
2. **Asset.** PROPOSAL.md says an entry's `asset` "must equal" the 402's asset. Both must be CAIP-19 with a
   chain identical to the entry's `network`. Namespace, reference and token id compare byte for byte, with one
   exception: an ERC-20 contract address (`eip155` network, namespace `erc20`, no token id, `0x` + 40 hex) is
   compared without case, because its case is only an EIP-55 checksum. An omitted or null 402 asset does not
   match an entry that names one, and an empty or non-CAIP-19 string matches nothing. An entry without
   `asset` matches any 402 asset, as specified.
3. **I-JSON noncharacters.** Strings and member names may not contain U+FDD0 to U+FDEF or U+xFFFE / U+xFFFF on
   any plane (RFC 7493 §2.1), literal or escaped. They are refused as `invalid-json`, like lone surrogates.
4. **Trailing dots and origins.** The resource origin is the WHATWG URL serialization: lowercase, IDN hosts in
   punycode, default port omitted. The body's `origin` must equal it exactly, so a Unicode `origin` is refused.
   A resource host ending in `.` is refused (`refused-origin`, flag `host-trailing-dot`) instead of being
   matched with or without the dot, and a `kid` ending in `.` is refused on its own.
5. **ML-DSA-65 support** is a cached known-answer self-test using the public key, message and signature of the
   `mldsa65-valid` vector, plus a check that an altered message fails. A runtime that cannot load the key is
   `runtime-unsupported`; one that throws otherwise or gets the self-test wrong is `runtime-error`. Both give
   `not-checked` / `unsupported-alg`. If the runtime throws while verifying an actual manifest, the result is
   `not-checked` / `verifier-error`, never `bad-signature`.
6. **DNS lookup failure.** A lookup that throws, returns a promise, or returns something other than a list of
   strings gives `not-checked` / `dns-lookup-failed`, which passes the #4524 result through like every other
   `not-checked`. A name with no records is still `no-key-record`. A promise (or other thenable), returned by
   the function or found in the map, is not awaited: the verifier attaches a rejection handler to it, so a
   lookup that fails later does not become an unhandled rejection in the caller's process.
7. **Nesting** is limited to 32 containers (objects and arrays, the root included), the same for empty and
   non-empty containers. This is an implementation choice; a v1 manifest needs 3.
8. **base64url** encodings with non-zero pad bits are rejected.
9. **Addresses** longer than 128 characters fail the schema, the limit the reference verifiers use.
10. **JCS.** The signing input uses an RFC 8785 serializer that is valid only for what the strict parser
    accepted (strings, integers in 0 to 2^53−1 in canonical form, booleans, null, arrays, objects). It is not
    a general JCS implementation and is not exported.

## Not in this version

- `wallet_sig` is reported, never verified. It is #4524's signed message; verify it with your #4524 verifier
  and pass that result as `payout_proof_4524`.
- No witness checkpoints and no `floor_source`: `pinned_floor` is taken as the caller provides it.
- No fetching or DNS resolution.

## Files

| Path | What |
|---|---|
| `payto-manifest.ts` | The verifier (MIT) |
| `run.mjs` | Vector runner (MIT) |
| `test/regression.mjs`, `test/mutations.mjs` | Regression and mutation tests (MIT) |
| `vectors/v1.4.0.json`, `vectors/LICENSE` | Upstream vectors, unmodified, and their Apache-2.0 license |
| `NOTICE` | Where the third-party material comes from |
| `CHANGELOG.md` | Changes between versions |

## License

MIT for the code (`LICENSE`). The vectors and the self-test constants taken from them are Apache-2.0; see
`NOTICE` and `vectors/LICENSE`.
