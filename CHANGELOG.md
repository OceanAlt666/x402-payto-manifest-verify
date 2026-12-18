# Changelog

## 0.1.1 - 2026-12-18

Fixed:

- A DNS lookup function that returned a promise, or a map value that was a promise, still gave
  `not-checked` / `dns-lookup-failed`, but a rejection of that promise was left unhandled and could end the
  caller's process. The verifier now attaches a rejection handler to any promise or thenable it receives as a
  lookup result. The result is unchanged.
- A client state that was not a plain record (an array, function, `Date`, `Map`, promise, class instance and
  the like) was read as two omitted fields, that is as a cold client. It now gives `client-state-invalid`
  with reason `client-state-not-record`, and `nextClientState()` returns it unchanged. Only own properties of
  the state are read.
- The README example read the state, verified and wrote it back with no protection against concurrent
  payments, so a slower payment could save a lower `highest_seen` over a higher one. The example now keys the
  state by paying identity and origin, stops when the resource has no usable origin, stops on
  `client-state-invalid` without saving, and declines on `refused-rollback`. It holds an exclusive lock per
  key from the read until signing is complete, re-reads and verifies the latest state under that lock,
  durably commits the merged state with a conditional update before signing (a write inside a transaction
  that has not committed is not enough), and on a failed conditional update reloads the state and verifies
  again. It starts from an empty state only when the store confirms that no record exists; a failed read or
  a damaged record stops automatic payment. "What stays with the caller" states the same rules.

Added:

- `mergeClientState(stored, next)`: combines the state stored now with the state computed for one fetch.
  Each floor becomes the higher of the two, so saving never lowers `highest_seen` or `pinned_floor`. Returns
  `null` if either state is damaged.
- Regression checks for the cases above, including child processes that confirm no unhandled rejection
  reaches the process, and three more mutations in `test/mutations.mjs`.

No change to the verification steps: the 79 v1.4.0 vectors give the same results.

## 0.1.0 - 2026-12-18

First version: a verifier for the signed payout manifest with sequence floor
(x402-foundation/x402#4564), checked against the v1.4.0 conformance vectors.
