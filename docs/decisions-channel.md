# Decisions: the Channel exhibit (payment-channel revocation and penalty)

Added 2027-01-01 as an extension of the live lab, for the roadmap row *Adaptor Gate |
Payment-channel revocation and penalty (Payment Channels cluster)*. This file records what
was built, why each choice was made, what was measured before and after, and what is left.

## What the exhibit is

Exhibit 4, **Channel**, between PTLC and Break It. The later tabs moved up one number
(Break It 05, Vectors 06, Honesty 07, Challenge 08). Placing it after PTLC follows the
lab's own order, from the swap to routed payments to the channels those payments move through.

A two-party Poon–Dryja channel at toy scale:

1. **Funding.** 100,000 sat in one output that needs both parties' BIP-340 signatures.
2. **States.** Three agreed splits, Alice/Bob 70/30, 40/60 and 20/80 thousand. Each party
   holds its own commitment for each state, and each commitment carries both signatures.
3. **Revocation.** On each move n → n+1 each party hands the other its state-n
   per-commitment secret. The receiver checks `secret·G` against the per-commitment point it
   already holds for that state and files the secret in BOLT #3's compact store, whose own
   double-check must also pass. A secret that fails either check is refused, not stored.
4. **Close.** Alice broadcasts one of her commitments and the run plays one of three endings,
   one event at a time:
   - **honest**: state 2. Bob finds no secret to punish with (state 2 was never revoked), takes
     his `to_remote`, and Alice sweeps her `to_local` at exactly confirmation + `to_self_delay`.
     Alice 20,000 / Bob 80,000, the agreed state.
   - **watched**: revoked state 0. Bob looks up Alice's state-0 secret, derives
     `revocationprivkey`, checks that its point is the output's `revocationpubkey`, and sweeps
     `to_local` at the next block. Alice's delayed sweep is refused as a double spend.
     Alice 0 / Bob 100,000.
   - **offline**: revoked state 0. Alice's sweep one block early is refused by the timelock; her
     sweep at exactly the delay lands. Bob comes back 56 blocks later with the correct key, and
     the chain refuses his penalty because the output is spent. Alice 70,000 / Bob 30,000
     against the agreed 20,000 / 80,000.

## What is real and what is modeled

- **Real.** BIP-340 signing and verification by `@noble/curves`' unmodified `schnorr`, for
  every commitment signature and every sweep. BOLT #3's derivations, written in
  `src/crypto/bolt3.ts` on top of the lab's chokepoint (`secp.ts`): `per_commitment_point`,
  `revocationpubkey`, `revocationprivkey`, the delayed key (`pubkey = basepoint +
  SHA256(per_commitment_point ‖ basepoint)·G`) and its private key, `generate_from_seed`, and
  the compact store (`insert_secret` with its double-check, `derive_old_secret`).
- **Modeled.** Transactions are data structures with this lab's own serialization and a
  tagged-hash digest. There is no txid, sighash, script interpreter, mempool, fees, dust limit,
  HTLCs or anchors. The 2-of-2 funding lock is two separate BIP-340 signatures over the
  digest: BOLT #3 itself uses ECDSA with a 2-of-2 script, and taproot channels use a MuSig2
  aggregate key, and neither is built here. `to_local`'s two spend paths are a rule the chain
  model enforces: a signature under `revocationpubkey` at any height, or a signature under
  `local_delayedpubkey` once the height reaches confirmation + `to_self_delay`. The first
  valid spend of an output wins. Heights are a counter. Keys are toy scalars derived from fixed
  labels by a tagged hash, so every reader of the same link sees the same run.

**Why BIP-340 rather than ECDSA.** The lab is a BIP-340 lab, and the BOLT #3 derivations do
not depend on the signature scheme: they produce secp256k1 key pairs, and a BIP-340 signer
normalises the scalar to the even-y point exactly as it does for any key. The 33-byte
compressed keys of BOLT #3 are kept where BOLT #3 hashes them, and BIP-340 signs and verifies
under their x-only halves.

**Why `to_self_delay` = 144.** About a day of blocks, a realistic order of magnitude, and it
costs nothing because heights advance by events rather than block by block.

## Sources and known answers

- **BOLT #3**, `03-transactions.md` at lightning/bolts commit
  `191462825ae341f0a27098765c075f01ca9bc6c2`. Appendix D and Appendix E are vendored
  byte-for-byte as `src/vectors/bolt3-appendix-d-e.md` (lines 1723–2000, sha256
  `f8850265…69dc32`, provenance in `src/vectors/PROVENANCE.md`) and parsed at run time by the
  page and by the tests, so no expected value is typed in from this lab's output. KATs used:
  - Appendix D, *Generation Tests*: `generate_from_seed 0 final node`, `FF final node`,
    `FF alternate bits 1`, `FF alternate bits 2`, `01 last nontrivial node`.
  - Appendix D, *Storage Tests*: `insert_secret correct sequence` and `#1` to `#8 incorrect`.
  - Appendix E: `derivation of pubkey from basepoint and per_commitment_point`,
    `derivation of private key from basepoint secret and per_commitment_secret`,
    `derivation of revocation pubkey from basepoint and per_commitment_point`,
    `derivation of revocation secret from basepoint_secret and per_commitment_secret`, plus
    the published `base_point` and `per_commitment_point` checked against their secrets.
  All 20 rows pass, in Vitest and on the page.
- **Poon and Dryja**, *The Bitcoin Lightning Network: Scalable Off-Chain Instant Payments*,
  draft 0.5.9.2, 14 January 2016, `https://lightning.network/lightning-network-paper.pdf`. A
  technical report with no DOI (OpenAlex and Crossref searches found only later papers about
  it). Read for §3.3.4: broadcasting an invalidated commitment sends all the money to the
  counterparty, provided they act within the agreed number of blocks; after that both
  transactions are valid and the paper says the time for dispute has ended. The offline ending
  models exactly that race, with Alice's delayed sweep landing first.
- **Aumayr et al.**, ASIACRYPT 2021 (already in Further reading), read from the owner's Drive
  copy `EP2020-0476` (ePrint 2020/476), Section 3 and Fig. 3, for the extension seam below.
- **Master Catalog.** Aumayr et al. is held (EP2020-0476). Poon–Dryja was not found in Drive by
  title searches ("Lightning Network", "Off-Chain Instant Payments"); it has no ePrint number,
  and no local copy was compared, so the absence is recorded as "not found by those searches",
  not as "not held". BOLT #3 is a specification and was not looked for.

## The negative claims (template §4.1d)

Both are scoped to this construction, reachable from the UI (the ending radio group), and
asserted in `e2e/claims.spec.ts` with every enforced check green
(`[data-enforced="false"]` count 0 of 6) and the limitation visible outside any disclosure.

1. **Validity is not finality** (watched ending, `#channel-negative-claim`). Alice's revoked
   broadcast passes every check the chain model runs — funding output unspent, digest
   recomputes, both funding signatures verify, outputs sum to the capacity, the agreed delay —
   and she loses her whole balance. `channel.test.ts` also asserts that the six checks return
   identical results for state 0 and state 2: nothing the chain checks can see revocation.
2. **Revocation deters only a watcher** (offline ending, `#channel-offline-claim`). Same
   broadcast, same six green checks, Bob's derived key is correct, and the revoked state wins.

## Extension seam: adaptor-signature punishment (not built)

In Aumayr et al.'s generalized channels one commit transaction per update is shared; each
party holds a pre-signature on it bound to its own *publishing* point, so publishing it leaks
the publishing secret to the other party, and the punishment path needs that secret together
with the revocation secret. The lab's `preSign`/`adapt`/`extract` are the pieces that would
need, but the construction was not built in this pass, so the exhibit names it as the seam
rather than imitating it. `channel.ts` does not import `adaptor.ts`.

## Tests and mutations

- `src/crypto/bolt3.test.ts` (24): the pinned excerpt and its shape, then every Appendix D
  and E vector, the index rule, `where_to_put_secret`, lookup from the store, and a control
  showing a one-order revocation hash does not reproduce Appendix E.
- `src/crypto/channel.test.ts` (23): BOLT #3 KATs as owners for the mutation runner, the
  commitments, every refusal by name, and the three endings' payouts worked by hand from the
  agreed states.
- `e2e/claims.spec.ts` (+7): both negative claims, the honest close, the revocation key
  re-derived from the points on screen by in-page arithmetic with the browser's own
  `crypto.subtle` SHA-256, the penalty and funding signatures checked by a separate BIP-340
  verifier (and refused under the wrong keys), the vector table's counts and one Appendix E
  row recomputed independently, the heights read off the sequence, and the URL round trip.
- `e2e/flows.spec.ts` (+1 test, ×4 browsers) and the a11y gate's walk (`e2e/gate.ts`) cover the
  new tab in all its states.
- **Mutations.** `scripts/channel-mutations.mjs`, 19 entries, run by the lab's existing
  runner: `npm run test:channel-mutations` (`node scripts/check-challenge-mutations.mjs
  channel`). The runner now takes a plan name (default `challenge`, unchanged behaviour) and
  writes `mutation-evidence-<plan>.json`; a plan that reaches more than one source file
  also records each file's sha256. Each mutation was also checked to typecheck: three first
  drafts written as `if (false && …)` broke TypeScript's narrowing and were rewritten.

## Baseline before any change, and the final run

Measured on this machine (2 CPUs, shared with another session), Playwright with one worker
on port 4792 via the new `PLAYWRIGHT_PORT` override (CI keeps 4681).

| suite | baseline | final |
|---|---|---|
| Python kit, python3 3.13 | 17 passed | 17 passed |
| Python kit, python 3.14 | 17 passed | 17 passed |
| Vitest | 150 passed, 12 files | 197 passed, 14 files |
| Playwright, total listed | 142 | 153 |
| Playwright, a11y + claims + challenge + flows-chromium + flows-mobile | 99 passed | 108 passed |
| Playwright, visual (13) | 13 failed locally | 13 failed locally |
| Playwright, flows-firefox + flows-webkit (30 → 32) | 30 failed locally | 32 failed locally |
| Challenge mutations | 71 of 71 caught | 71 of 71 caught |
| Channel mutations | — | 19 of 19 caught |
| `npm run build` (reading check, tsc, vite) | passed | passed |

The two red groups were red before anything changed and are environmental, not lab defects:
the Firefox and WebKit builds Playwright 1.64.1 wants are not installed on this machine
(`Executable doesn't exist at /opt/pw-browsers/firefox-1555`), and the visual snapshots are
baselined in the CI Playwright container, whose text rendering this machine does not match.
CI runs both groups in that container.

**Size.** The lab has no size budget. The main chunk grew from 198.6 kB to 239.6 kB
(68.6 → 81.0 kB gzip), about 13 kB of it the vendored Appendix D/E text the page parses.

## Corrections made because the new exhibit made them wrong

- Honesty panel: "anything resembling Bitcoin or Lightning" under NOT BUILT became "any real
  Bitcoin or Lightning node or transaction", with a sentence saying the Channel exhibit uses
  BOLT #3's derivations on modeled transactions. New REAL, MODELED, NOT BUILT rows, a threat
  model line, a negative claim, and the two new sources.
- README: What It Is, the real/modeled table, the negative claims, the exhibit list
  (renumbered), presenter links, What Can Go Wrong, Real-World Usage, test counts and the KAT
  files.
- Header comments in `ui/breakit.ts`, `ui/vectors.ts` and `ui/honesty.ts` renumbered.
  Comments in `crypto/adaptor.ts` that cite "exhibit 5" and "exhibit 7" use the brief's act
  numbers, were already out of step with the tabs, and were left alone.

## The visual baselines

Adding a tab changes the exhibit strip. The Linux baselines can only be produced in the CI
container, so the first push was allowed to fail its browser gate (the deploy is gated on it,
so nothing was published from that run). CI run 53236136623 passed 152 of 153 browser tests,
Firefox and WebKit included; the one failure was `phone opening, first viewport`. Its
`-actual.png` from the first attempt and from the retry are byte-identical (sha256
`9d1c15c9…cfc165`), and read beside the old baseline the only difference is the strip: eight
tabs in four rows where there were seven. That render is now the Linux baseline. The desktop
opening snapshot did not change beyond its tolerance and was left alone. The macOS
(`-darwin`) copy of the phone snapshot could not be regenerated here and is stale for a local
run on a Mac; CI does not use it.
