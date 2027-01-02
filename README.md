# Adaptor Gate

**BIP-340 Schnorr adaptor signatures · secp256k1**

A pre-signature that becomes a real Schnorr signature when its holder supplies the secret — and
completing it hands that secret to whoever held the pre-signature.

**[Live demo](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/)**

---

## What It Is

An adaptor signature is a signature with a piece missing. A signer produces a
**pre-signature** that is provably bound to a public point `T`, and it is *not* a valid
signature — BIP-340's own verifier rejects it. Whoever knows the secret `t` behind that
point (`T = t·G`) can add or subtract `t`, according to the parity of `R + T`, and turn it
into a signature the real verifier accepts.

The one fact this lab exists to teach is what follows from that. For a pre-signature `ŝ`
and its completed signature `s` on the same nonce commitment:

```
s − ŝ ≡ ±t  (mod n),   where T = t·G
```

with the sign fixed by the parity of `R + T`. So completing the signature and publishing
the secret are **the same act**. Atomic swaps and PTLCs are applications of that single
fact rather than separate topics, and both are built here on top of the same four
functions.

The **Channel** exhibit turns to what payment channels do with old states. A two-party
channel moves from state to state; at each move both sides hand over the revocation secret
for the state they are leaving, Poon–Dryja style, with BOLT #3's own per-commitment secrets
and revocation-key derivation (checked against its published Appendix D and E vectors). A
revoked state stays perfectly valid, so the exhibit broadcasts one and plays three endings:
an honest close, a cheat caught inside `to_self_delay` where the victim takes everything,
and a cheat where the victim was offline past the delay and the old state wins.

In the **Challenge** tab you write the program yourself: Python that compares a pre-signature with
the published signature to find `t`, and then uses `t` to complete another pre-signature. The page measures how often your
program is right. This is the purpose of an adaptor signature, not a break of one.

**The exact primitives.** BIP-340 Schnorr over secp256k1 — tagged-hash challenge, x-only
keys, the even-y nonce rule — via `@noble/curves` 2.4.0. The adaptor layer
(`preSign`, `preVerify`, `adapt`, `extract`) is this lab's own code written on top of the
library's point and scalar operations, and the signature it finally produces is verified
by the **library's unmodified BIP-340 `verify`**, never by this lab. The construction is
the one formalized in Aumayr et al. (ASIACRYPT 2021). Dai, Okamoto and Yamamoto
(INDOCRYPT 2022) then strengthened extractability and formalized on-chain unlinkability;
Gerhart et al. (EUROCRYPT 2024) add pre-verify soundness and re-prove this concrete
Schnorr construction under their stronger framework. This lab demonstrates that validated
DLog/Schnorr instantiation, not every generic security notion.

**The security model.** Security of an honest pre-signature rests on the discrete
logarithm problem in the random-oracle model. The threat model shown in-page: the signer
is honest but may reuse nonces; the counterparty may send malformed or wrong-`T`
pre-signatures; the modeled ledgers are assumed honest and live.

**Not production crypto — a teaching demo.** Keys come from values typed into a text box,
nothing is constant-time, nothing is persisted, and no part of this should be used to move
anything of value.

### What is real, and what is modeled

| | |
|---|---|
| **Real** | secp256k1 arithmetic and BIP-340 tagged hashing, checked against BIP-340's own 19 published vectors *before* any lab code was built on the library. |
| **Real** | The adaptor layer itself, and the final signature verified by the library's unmodified `verify`. |
| **Real** | Nonce-reuse key recovery, run against this lab's own `preSign`, proved by signing a fresh message the library then accepts. |
| **Modeled** | The ledgers — deterministic state machines whose spend condition is "a valid BIP-340 signature under key `P` over this message". The signature check is real; there is no chain, script, mempool or fee. A real deployment would lock coins in a 2-of-2 joint key with a timelocked refund (see MuSig Gate); this lab models the lock so the adaptor arithmetic stays in view. |
| **Modeled** | Timelocks — a step counter enabling a refund path, not a consensus mechanism. |
| **Modeled** | PTLC routing — three hops, real pre-signatures, no channel state, fees, network or onion routing. |
| **Real** | The Channel exhibit's keys and secrets: BOLT #3 `revocationpubkey`, `revocationprivkey` and delayed-key derivation, `generate_from_seed` and the compact secret store, run live against BOLT #3's Appendix D and E vectors; every commitment and sweep signed and verified with BIP-340 by the library. |
| **Modeled** | The payment channel. Transactions are data structures with this lab's own serialization and digest, not Bitcoin transactions: no txid, sighash, script interpreter, mempool, fees, dust, HTLCs or anchors. The 2-of-2 funding lock is two BIP-340 signatures, not a MuSig2 key (BOLT #3 itself uses ECDSA in a 2-of-2 script). `to_self_delay` is a block-height counter, and the first valid spend of an output wins. Keys are toy values derived from fixed labels. |
| **Not built** | ECDSA adaptors (a different, more involved construction), MuSig2 adaptors, any multi-party signing, any network or real chain data, post-quantum adaptor constructions, HTLCs inside a channel, and adaptor-signature punishment as in generalized channels (Aumayr et al.) — named on the Channel exhibit as its extension seam. |

### What it does NOT prove

- A pre-signature does not reveal `t`. What it *does* do is pin **which** `t` would
  complete it — a commitment to the secret, not a leak of it.
- **A correct extraction does not mean a swap was safe.** Extraction can return exactly
  the right secret while the counterparty's pre-signature committed to a different point,
  and no check on the page raises a failure code for that — there is no code to raise. The
  absence of one *is* the exhibit. Only pre-verifying against the `T` the payment names
  detects it. Exhibit 2 drives that state and shows every check passing while the funds
  are gone.
- Per-hop decorrelation is an algebraic property of the identifiers only. It does not make
  a routed payment private: amounts, timing and topology all still correlate and none are
  modeled.
- Passing this lab's fixtures establishes no conformance. There are no official adaptor
  vectors to conform to.
- **A commitment the chain accepts is not the state that settles.** In the Channel exhibit
  Alice broadcasts revoked state 0: both funding signatures verify, the digest recomputes, the
  outputs add up, the delay is the agreed one — every check the chain runs is green — and she
  loses her whole balance, because validity is not finality in a revocable channel. And with
  the same broadcast and Bob offline past `to_self_delay`, every check is still green, his
  revocation key is still correct, and the revoked state wins. Revocation deters only a
  counterparty who is watching the chain, or a watchtower paid to.
- Passing BOLT #3's Appendix D and E vectors shows the key derivations and per-commitment
  secrets are right. It does not make the modeled transactions Lightning transactions.

## Exhibits

1. **The Relation** — the headline, reachable in **one action**. Press *Run the relation*
   and four computed stages appear: lock a secret behind a point; pre-sign against it and
   watch BIP-340 `verify` reject the pre-signature while pre-verification accepts it; apply
   the parity-selected `±t` and get a signature the library accepts; subtract the two and read `t` back out. The
   mechanism is drawn as the dominant object, and the subtraction wears `t`'s colour only
   when the computed equality holds — **press *Try a wrong t* and it goes red**, which is
   what makes the green state evidence rather than decoration. Every raw value lives behind
   *Inspect exact values*; you can also step the four stages one at a time.
2. **Cross-Ledger Swap** — two modeled ledgers, advanced **one transition at a time**,
   because the order is the lesson and an exhibit that prints its ending hides what produced
   it. Actor lanes show who knows `t`, who holds which pre-signature, and what each ledger
   has published at that moment. Alice completes Bob's pre-signature and publishes; Bob
   reads those bytes *off ledger B* and extracts `t`; Bob claims on ledger A. Two toggles:
   Bob skips pre-verification, and Alice pre-signs against a different `T`. Each alone is
   harmless; together they are a total loss, with every check Bob ran still reporting success.
3. **PTLC vs HTLC** — three hops, both strips computed from one run: three distinct adaptor
   points against one repeated hash. Settlement is **causal**, not narrated — it starts at
   the last hop, and each hop can only be completed with the secret its payee *derived* from
   the hop below it (extracted value plus its own blinding). Two break controls: corrupt a
   hop's published signature, or hand a payee the wrong blinding scalar. Both stall every
   hop upstream and leave those downstream untouched, and they fail for different reasons —
   the second is the sharper one, because that hop's signature is valid and its extraction
   is exactly right, and the hop above it still cannot settle.
4. **Channel** — a two-party channel funded with 100,000 sat, moved through three agreed
   states (70/30, 40/60, 20/80 thousand), each commitment signed by both sides, and each move
   revoking the old state by handing over its BOLT #3 per-commitment secret, which the
   receiver checks against its point and files in the compact store. Then Alice closes, one
   event at a time, in one of three ways: honestly with state 2 (Bob finds no secret to punish
   with, Alice waits out the delay); with revoked state 0 while Bob watches (he derives
   `revocationprivkey` and sweeps her output at the next block: Bob 100,000, Alice 0); or with
   revoked state 0 while Bob is offline (her early sweep is refused by the timelock, her sweep
   at exactly `to_self_delay` lands, and Bob's correct penalty arrives too late: Alice 70,000
   against the agreed 20,000). The chain's broadcast checks, the exact keys and signatures,
   and all 20 BOLT #3 Appendix D and E rows, computed beside the specification's values, are on
   the panel.
5. **Break It** — the naive-nonce toggle makes two pre-signatures on one message share a
   nonce; the key falls out and a forged signature on a fresh message is accepted by the
   library. A second toggle shows the edge case where the nonce *is* reused but the
   two-equation subtraction is uninformative. This deliberately naive nonce is H(m),
   which is public: a separate one-equation calculation still recovers the key.
6. **Vectors & Fixtures** — BIP-340's 19 official vectors run live, and this lab's pinned
   adaptor fixtures. Every row prints the computed value beside the expected one whether or
   not they match, and **one fixture row is wrong on purpose** and reports failure.
7. **What This Is & Isn't** — real / modeled / not built, the threat model, the negative
   claims, and the sources.
8. **Challenge** — a Python workspace with two exercises. See the next section.

## Challenge: read the secret, then use it

The last tab is a Python workspace (Recover, Advanced). You are Bob in the cross-ledger swap of
exhibit 2, at the moment when Alice has published on ledger B. Your program
`def recover(oracle) -> bytes:` runs in the page, once per game, from a fresh start. Every game
makes new keys for Alice and Bob, a new `t`, new nonces and new messages.

| exercise | `oracle.info()` returns | your program returns | how a game is won |
|---|---|---|---|
| Extract the secret from ledger B | `T`, and `ledger_b` with Bob's `pre_signature` and the `signature` that Alice published | `t`, 32 bytes, most significant byte first | `t` is from 1 to `n − 1`, and `t·G` is exactly `T`. `−T` has the same x and does not count. |
| Complete the signature for ledger A | the same, and `ledger_a` with Alice's `pre_signature`, her `public_key` and the `message` | 64 bytes: `x(R + T)`, then `s` | the modeled ledger A accepts the signature, which means that the library's unmodified BIP-340 `verify` accepts it |

- **The values.** A `pre_signature` holds `R`, `sum_x` (that is `x(R + T)`), `parity` (`"even"` or
  `"odd"`, for the y-coordinate of `R + T`) and `s_hat` (the number `ŝ`). `oracle.info()` is free, at most 8 calls per
  game. A wrong type, a wrong length, an argument to `info()` or a ninth call ends the game as an
  error, never as a win or a loss.
- **The lesson is the sign.** BIP-340 always uses the point with the even y. So Alice computes
  `s = ŝ + t` when `R + T` has an even y, and `s = ŝ − t` when it has an odd y. A program that always
  returns `s − ŝ` wins only the even games. For a random nonce and a random `t`, that is exactly
  `1/2 − 1/(n − 1)` of the games. In the second exercise, a program that ignores the sign in both
  steps is right when the two parities agree, because its two mistakes cancel: again about half.
- **Predicted results.** Both worked solutions win every game. The starters and the controls (the
  solutions without their key step) win none. A guess has a chance of about `1/n`. The programs that ignore
  the sign win about half of the games, and `e2e/challenge.spec.ts` checks that they win some and lose
  some out of 20.
- **There is no fixed version.** Nothing is broken here. The pre-signature is made so that its holder
  learns `t` when the completed signature is published. Somebody without the pre-signature does not.
- **The Python kit** (`adaptor-gate-python-kit.zip`, built from `python/`) plays the same games on your
  own computer with Python 3.10 or newer: `python3 run_game.py starters/extract_secret.py`. Its
  `oracle.py` and `labkit/secp256k1.py` are a separate Python version of the games.
- **The fixture** `python/fixtures/adaptor-secret.json` holds all 19 published BIP-340 vector rows and
  nothing else, because no standard publishes adaptor vectors. The Vitest suite and the kit tests use the published
  key pairs as pairs `(t, T)`, and build pre-signatures from published signatures by taking `t` out.

## When to Use It

- Use it to see why completing an adaptor signature and publishing a secret are the same
  act, because the subtraction runs on screen against the real `t` rather than being
  asserted.
- Use it to understand atomic swaps without a chain in the way, because the ledgers are
  reduced to the one rule that matters and the ordering is driven rather than drawn.
- Use it to see why pre-verification is not optional, because the loss it prevents is
  reachable through two checkboxes and every other check still reports success.
- Use it to see how PTLCs decorrelate a route, because both the point strip and the hash
  strip are derived from the same payment in the same run.
- **Do NOT use it** to move funds, to generate keys, or as a reference implementation of
  adaptor signatures. It is a teaching demo, it is not constant-time, and its ledgers are
  models.

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-adaptor-gate/**

The active exhibit and the important failure modes live in the URL, so a link restores
exactly what you were looking at and survives refresh and Back. A presenter path:

| | |
|---|---|
| the relation | [`#e=relation&stage=4`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=relation&stage=4) |
| the headline falsified | [`#e=relation&stage=4&t=wrong`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=relation&stage=4&t=wrong) |
| an honest swap | [`#e=swap&sc=7`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=swap&sc=7) |
| the swap loss | [`#e=swap&cheat=1&skip=1&sc=7`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=swap&cheat=1&skip=1&sc=7) |
| PTLC, chain broken | [`#e=ptlc&corrupt=2&hops=3`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=ptlc&corrupt=2&hops=3) |
| PTLC, wrong blinding | [`#e=ptlc&blind=3&hops=3`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=ptlc&blind=3&hops=3) |
| channel, revoked state punished | [`#e=channel&close=watched&cc=12`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=channel&close=watched&cc=12) |
| channel, victim offline | [`#e=channel&close=offline&cc=13`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=channel&close=offline&cc=13) |
| nonce reuse | [`#e=break&naive=1`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#e=break&naive=1) |
| the Python Challenge | [`#challenge`](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#challenge) |

Except in the Challenge, which draws new random values for every game, inputs are deterministic, so two people opening the same link see the same proof.

Pre-sign a message and watch the real verifier refuse the pre-signature; complete it with a
wrong `t` and watch the headline badge go red and the verifier refuse the result; complete
it with the real one and read the secret back out; run the swap honestly and then break it
two ways; compare per-hop PTLC points against a repeated HTLC hash; recover a private key
from two pre-signatures that reused a nonce and see the forged signature accepted; and read
all 19 BIP-340 vectors and the fixture table, including the row that fails on purpose.

## What Can Go Wrong

- **The parity of `R + T` fixes a sign, and getting it wrong is the classic adaptor bug.**
  `s = ŝ + t` when `R + T` has even y and `s = ŝ − t` when it has odd y. Both branches are
  exercised by pinned fixtures; a lab that only ever hits the even branch fails its claims.
- **`R` and `T` both travel x-only**, so both denote the even-y point and both the nonce
  scalar and the adaptor scalar must be normalised to match. Skipping the normalisation on
  `R` produces a pre-signature that pre-verifies against the negation of the point it was
  built from — caught here by a test during the build.
- **A nonce that does not bind `T`** lets two pre-signatures on one message share `R`, and
  the key falls out in this fixed-message experiment. The two-equation attack needs
  a nonzero challenge difference (or sum when the parities differ). With the same message
  and `T`, the equations are identical and that subtraction recovers nothing. The naive
  H(m) nonce has another flaw: it is publicly computable, so one pre-signature already
  reveals `d = (ŝ − k_adj) / e mod n` when `e` is nonzero. A failed two-equation attack
  therefore does not establish key secrecy. With other messages, even the same `T` can
  have different challenges.
- **Recovery is two equations, not one.** When both `R + T` parities agree the nonce
  cancels in the difference; when they differ it cancels in the **sum**. A recovery
  implementing only the difference branch silently fails on half its inputs.
- **A wrong-`T` pre-signature is not malformed.** It pre-verifies perfectly against the
  point it was actually built for. Nothing detects it except pre-verifying against the `T`
  the payment names.
- **A right answer reached by a wrong causal chain is still wrong.** The PTLC exhibit
  originally computed every hop secret up front and settled each hop with its own
  precomputed value while displaying the extracted one beside it. Every number matched, the
  screen said settlement propagates backward, and a test proved the derivation *could* work
  — but the state transition took a shortcut, so corrupting a downstream signature would not
  have stopped an upstream hop. It is fixed structurally rather than by comment: settlement
  has access to exactly one secret and can complete a hop with nothing else. The tests that
  distinguish the two are the wrong-blinding cases, because only a fault that makes the
  derived value differ from the precomputed one can tell them apart.
- **The library has a fail-open precondition at the identity point.** `Point.ZERO.toBytes()`
  throws, but `Point.ZERO.x` returns `0n` and `hasEvenY()` returns `true`, both silently.
  A layer that reads `x(R+T)` or its parity straight off the library would compute a
  well-formed-looking challenge over `x = 0` for the degenerate case. This lab puts one
  chokepoint in front of the library that refuses the identity, and a test asserts the raw
  calls giving those wrong answers beside the chokepoint refusing them.

- **A revoked channel state is not a malformed one.** It carries both parties' valid
  signatures, so nothing that checks transactions can tell it from the current state. Only the
  counterparty's stored per-commitment secret makes it punishable, and only inside
  `to_self_delay`. After that the delayed sweep and the penalty are both spendable and whichever
  lands first takes the output.
- **The two hashes in the revocation key are the same two points in opposite orders.** A
  derivation that hashed `revocation_basepoint ‖ per_commitment_point` for both terms looks
  right and reproduces none of BOLT #3's Appendix E. Swapping the two arguments of the whole
  function, by contrast, changes nothing, since the formula is symmetric under that swap — a
  test meant to catch a swapped-order bug that way proves nothing, and the first such test
  written here did exactly that before it was replaced.

## Real-World Usage

Adaptor signatures are the basis of **scriptless scripts**: conditions enforced by
signature algebra rather than by on-chain script. In practice that means cross-chain
atomic swaps, where one party's claim publishes the secret the other needs, and
**PTLCs** — the point-based replacement for Lightning's HTLCs, which removes the shared
payment hash that makes every hop on a route linkable. The construction is also used for
discreet log contracts and for atomic multi-path payments. Bitcoin's Taproot activation
(BIP-340 Schnorr) is what made the single-signer form practical on-chain; the joint-key
lock a real deployment would use is MuSig2 territory. Lightning channels today punish a
revoked state with exactly the BOLT #3 revocation keys the Channel exhibit derives, and
watchtowers exist because that punishment only works while somebody is watching.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-adaptor-gate.git
cd crypto-lab-adaptor-gate
npm install
npm run dev
```

No environment variables are required. To run the browser gates you also need the
Playwright browsers: `npx playwright install --with-deps chromium firefox webkit`.

## Build & Verify

```bash
npm run build       # tsc --noEmit && vite build
npm test            # 17 tests of the Python kit, then 197 unit tests across 14 files (Vitest)
npm run test:a11y   # 153 browser tests: axe WCAG gate, claims, visual snapshots,
                    # the Python Challenge, and functional flows in 4 browsers
npm run test:challenge-mutations   # 71 deliberate mistakes in the Challenge rules, each caught by a named test
npm run test:channel-mutations     # 19 deliberate mistakes in the Channel mechanism, each caught by a named test
```

`npm test` needs Python 3.10 or newer as `python3`. The kit tests use only its standard library.

**Unit tests — 197.**

| suite | what it pins |
|---|---|
| `src/crypto/bip340-kat.test.ts` | **The library gate.** All 19 rows of BIP-340's `test-vectors.csv`: verify results on all 19, byte-exact deterministic signatures on the 8 signable rows. Also pins the vector file's own sha256 and re-measures its shape. |
| `src/crypto/secp.test.ts` | The chokepoint, including the raw library calls giving fail-open answers at the identity where the chokepoint throws. |
| `src/crypto/adaptor.test.ts` | Invariants 1–8 and every edge case, over fixtures covering all four `P`/`R+T` parity combinations. |
| `src/crypto/adaptor-independent.test.ts` | **The independent re-derivation.** A self-contained affine BigInt secp256k1 — its own modular inverse, point addition, ladder, `lift_x` and tagged hash — that imports neither `adaptor.ts` nor the library's `Point`, and agrees on every intermediate value. |
| `src/crypto/attacks.test.ts` | Nonce-reuse recovery on both algebraic branches, with a test proving the sum branch is load-bearing. |
| `src/crypto/swap.test.ts` | Swap atomicity, the ledger's real signature checks, and the wrong-`T` loss. |
| `src/ci-pins.test.ts` | That CI's Playwright container tag still matches the installed `@playwright/test`, and that the preview port is a single literal all three config sites read. |
| `src/crypto/ptlc.test.ts` | Per-hop decorrelation, and the **causality** of settlement: that each hop consumes the value extracted from the hop below it, and that corrupting a signature or a blinding stalls every hop upstream while leaving those downstream untouched. |
| `src/crypto/student-review.test.ts` | Full-point extraction rejects the opposite point with the same x-coordinate, signature scalar zero remains in range, and a public nonce exposes the signing key from one pre-signature. |
| `src/ui/evidence.test.ts` | Reference summaries require every named row and its expected outcome; missing rows, duplicates and offsetting failures cannot produce success. |
| `src/provenance.test.ts` | The order of the cited research and the limits of this lab's claims, in this README and on the page. |
| `src/crypto/bolt3.test.ts` | **The channel's key gate.** BOLT #3 Appendix D (all 5 `generate_from_seed` vectors and all 9 compact-storage sequences) and Appendix E (all 4 derivations, plus the published points from their secrets), parsed from the vendored specification text, whose sha256 and shape are pinned. |
| `src/crypto/channel.test.ts` | The Channel: both signatures on every commitment, the revocation key mixing the counterparty's basepoint with the holder's point, every refusal by name (a secret that does not match its point, a missing signature, a tampered balance, outputs that do not add up, a second broadcast, a sweep before the delay, a sweep under the wrong key, a stored secret that does not give the output's key), and the three endings' payouts worked by hand. |
| `src/challenge/adaptor-secret.test.ts` | The Challenge: each win condition on its own, all four parity cases, what `info()` discloses, fresh values in every game and where each one is used, misuse, every explanation, and the published BIP-340 rows. |

**KAT files.** `src/vectors/bolt3-appendix-d-e.md` is BOLT #3 Appendix D and Appendix E
(lines 1723–2000 of `03-transactions.md` at lightning/bolts commit `191462825ae3`), vendored
byte-for-byte and parsed at run time by both the page and the tests; provenance and sha256 in
`src/vectors/PROVENANCE.md`. `src/vectors/bip340-test-vectors.csv`, vendored byte-for-byte from
`bip-0340/test-vectors.csv` in `bitcoin/bips` with its provenance, sha256 and measured
shape recorded in `src/vectors/PROVENANCE.md`. There are **no official single-signer
Schnorr adaptor vectors** — neither BIP-327 nor secp256k1-zkp publishes any — so this
lab's adaptor fixtures in `src/crypto/fixtures.ts` are self-derived, are never labelled
official, and are guarded by the independent re-derivation above.

**Browser gates — 153 tests.**

- `e2e/a11y.spec.ts` — the axe-core WCAG 2.1 A/AA gate, run against the **production
  build** at desktop and 380px. Zero violations and zero `incomplete` findings; contrast is
  additionally computed arithmetically, and the non-text (1.4.11) baseline is **empty**,
  measured for this lab rather than inherited.
- `e2e/claims.spec.ts` — 53 claims that the page tells the truth: cross-checks between
  surfaces, parts-sum-to-whole over the vector classes and fixture rows, and independent
  re-derivations evaluated in the browser with arithmetic sharing no code with the bundle.
  Includes the negative-claim fixture (every check green, funds gone, the limitation on
  screen), the PTLC causality claims, the URL-state round trip, and the measured assertions
  that the first meaningful action falls inside a 1280x900 viewport, and that on a 390x844
  phone the exhibit strip is in the first screen and one tap on it brings that action into view.
  The Channel claims re-derive the revocation key from the points on screen, check the
  penalty and both funding signatures with a separate BIP-340 verifier (the browser's own
  `crypto.subtle` SHA-256 and the in-page curve), re-derive an Appendix E row, read the block
  heights off the sequence, and hold both Channel negative claims to the §4.1d shape.
- `e2e/flows.spec.ts` — functional walkthroughs of every exhibit in Chromium, Firefox,
  WebKit and a mobile viewport.
- `e2e/challenge.spec.ts` — real Python in the page, in Chromium: both solutions, starters and
  controls, the programs that ignore the sign, every kind of misuse, the links, the tab, and the
  axe gate on the finished panel at three widths.
- `e2e/visual.spec.ts` — 13 focused snapshots, baselined for **both** macOS and Linux so
  the gate runs locally and in CI rather than only where it was authored. CI runs the
  browser gate **inside the Playwright container**, because the bare `ubuntu-latest` runner
  does not render text identically to the image the baselines came from — comparing across
  the two failed all 13 on the first run, and re-baselining against the runner would have
  tied them to an image that changes underneath. Deliberately
  narrow: the opening states, the mechanism in each of its three readings, the three swap
  outcomes, the two nonce modes, and PTLC settlement at its first, final and broken
  transitions. The giant vector tables are not snapshotted — the claims suite already
  checks them value by value. Tolerance is tight for a measured reason: at the usual 1%
  a semantic colour swap moved fewer pixels than the allowance and every snapshot still
  passed, so it was tightened until that mutation fails.

The original claim suite records its source-mutation targets in `e2e/claims.spec.ts`.
The student-review controls additionally exercise blank and out-of-range input,
opposite-point extraction, both parity branches, and two offsetting fixture errors
in an isolated HTTP response. Unit controls cover missing and duplicated evidence.

The CI workflow gates the Pages deploy on **all** of it — `npm test`, the build, then the
full Playwright run — so a broken proof, a broken claim or an accessibility regression
blocks a publish.

## Performance

Everything runs in the browser on a single 256-bit curve; the whole unit suite takes about
two seconds, and the heaviest page operation is the fixture table, which performs five
full pre-sign/adapt/extract round trips plus 19 vector verifications on render. The opening
exhibit does one pre-signature at mount and nothing else until you press a button.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **BIP 340 signature specification.** Pieter Wuille, Jonas Nick, Tim Ruffing. Schnorr Signatures for secp256k1. BIP 340, assigned 2020-01-19. [Official BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki). The byte-level signature and verification specification used by the lab.
- **Schnorr construction.** C. P. Schnorr. Efficient signature generation by smart cards. Journal of Cryptology, 1991, pp. 161-174. [doi:10.1007/BF00196725](https://doi.org/10.1007/BF00196725). The original journal publication of the Schnorr signature construction.
- **SHA-256 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining hash-function specification for the component.
- **Standalone adaptor-signature construction.** Lukas Aumayr, Oguzhan Ersoy, Andreas Erwig, Sebastian Faust, Kristina Hostáková, Matteo Maffei, Pedro Moreno-Sanchez, Siavash Riahi. Generalized Channels from Limited Blockchain Scripts and Adaptor Signatures. ASIACRYPT 2021, LNCS 13091, pp. 635–664, 2021. [doi:10.1007/978-3-030-92075-3_22](https://doi.org/10.1007/978-3-030-92075-3_22). The original standalone adaptor-signature definition and generalized-channel construction cited by the lab. It supplies the pre-sign/adapt/extract baseline; later refinements and the lab’s precise BIP-340 encoding remain separately documented.
- **Original Fiat–Shamir approach.** Amos Fiat, Adi Shamir. How To Prove Yourself: Practical Solutions to Identification and Signature Problems. Advances in Cryptology — CRYPTO ’86, LNCS 263, pp. 186–194, 1987. [doi:10.1007/3-540-47721-7_12](https://doi.org/10.1007/3-540-47721-7_12). Original Fiat–Shamir transformation background for the hash-derived Schnorr challenge. BIP 340 separately fixes tagged hashing, x-only encodings and parity rules; this historical paper does not specify the Bitcoin adaptor layer.
- **Atomic swaps from adaptor signatures.** Sri AravindaKrishnan Thyagarajan, Giulio Malavolta, Pedro Moreno-Sanchez. Universal Atomic Swaps: Secure Exchange of Coins Across All Blockchains. 2022 IEEE Symposium on Security and Privacy (SP), pp. 1299–1316, 2022. [doi:10.1109/sp46214.2022.9833731](https://doi.org/10.1109/sp46214.2022.9833731). Builds atomic swaps for Schnorr and ECDSA blockchains from adaptor signatures and time-lock puzzles, with no on-chain script beyond signature verification; Exhibit 2 and the Challenge play the adaptor part of such a swap on two modeled ledgers, where the timelock is only a step counter.
- **Attack on payment paths and anonymous multi-hop locks.** Giulio Malavolta, Pedro Moreno-Sanchez, Clara Schneidewind, Aniket Kate, Matteo Maffei. Anonymous Multi-Hop Locks for Blockchain Scalability and Interoperability. Network and Distributed System Security Symposium (NDSS 2019), 2019. [doi:10.14722/ndss.2019.23330](https://doi.org/10.14722/ndss.2019.23330). Reports an attack on all major payment-channel networks, the Lightning Network included, that lets an attacker steal the fees of honest intermediaries on the same payment path, and defines anonymous multi-hop locks as the fix, including a construction from ECDSA signatures that needs no scripts; the PTLC exhibit follows the same idea with Schnorr adaptor points, a different point on every hop where an HTLC route repeats one payment hash.
- **Key recovery from reused deterministic nonces.** Jonas Nick, Tim Ruffing, Yannick Seurin, Pieter Wuille. MuSig-DN: Schnorr Multi-Signatures with Verifiably Deterministic Nonces. ACM CCS 2020, pp. 1717–1731, 2020. [doi:10.1145/3372297.3417236](https://doi.org/10.1145/3372297.3417236). Explains why derandomized nonces such as RFC 6979 are unsafe in multi-signatures, where an attacker can make an honest signer produce two different partial signatures with the same nonce and so learn the secret key, and fixes this by deriving each nonce from the message and all signers’ public keys, with a zero-knowledge proof that it was done; Break It shows the same failure with a nonce derived from the message alone, which does not bind T.
- **Revocable payment channels.** Joseph Poon, Thaddeus Dryja. The Bitcoin Lightning Network: Scalable Off-Chain Instant Payments. Draft version 0.5.9.2, 14 January 2016. [Lightning Network paper (PDF)](https://lightning.network/lightning-network-paper.pdf). Introduces revocable commitments and the breach remedy: after a channel update each side can revoke the old state, and a party who broadcasts a revoked state loses the whole channel balance to the counterparty, provided the counterparty acts within the agreed number of blocks; the Channel exhibit plays all three endings on modeled transactions.
- **Lightning key derivation and test vectors.** Lightning Network developers. BOLT #3: Bitcoin Transaction and Script Formats. lightning/bolts, 03-transactions.md, commit 191462825ae341f0a27098765c075f01ca9bc6c2 (2026-10-19). [BOLT #3 at a fixed commit](https://github.com/lightning/bolts/blob/191462825ae341f0a27098765c075f01ca9bc6c2/03-transactions.md). Specifies the per-commitment secrets, the revocationpubkey and delayed-key derivations and the to_self_delay output the Channel exhibit uses, and publishes the Appendix D and Appendix E test vectors the exhibit runs live; BOLT #3 itself signs with ECDSA in Bitcoin scripts, where this lab signs modeled transactions with BIP-340.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`, and Related demos below comes from `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Schnorr Forge](https://systemslibrarian.github.io/crypto-lab-schnorr-forge/)
- [MuSig Gate](https://systemslibrarian.github.io/crypto-lab-musig-gate/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Bitcoin Script](https://systemslibrarian.github.io/crypto-lab-bitcoin-script/)
- [Bitcoin Wallet](https://systemslibrarian.github.io/crypto-lab-bitcoin-wallet/)

<!-- END GENERATED RELATED DEMOS -->
