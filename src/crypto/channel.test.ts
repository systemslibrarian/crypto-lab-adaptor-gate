// The Channel exhibit: revocation and penalty in a modeled Poon–Dryja channel.
//
// Expected outcomes are the scenario's own arithmetic, worked by hand from the three
// agreed states (70/30, 40/60, 20/80 thousand sat of a 100,000 sat channel) -- never
// read back from runChannel's output. Key derivations are held to BOLT #3's published
// Appendix D and E vectors, parsed from the vendored specification text.
//
// Every test title here that scripts/channel-mutations.mjs names as an owner is a
// mutation target: that script breaks the mechanism and requires the test to fail.

import { describe, it, expect } from 'vitest'
import { schnorr } from '@noble/curves/secp256k1.js'
import {
  runChannel,
  makeParty,
  channelIdOf,
  buildCommitment,
  perCommitmentSecretOf,
  receiveRevocation,
  derivePenaltyKey,
  newChain,
  broadcast,
  broadcastChecks,
  advance,
  spendToLocal,
  signSweep,
  commitmentDigest,
  settled,
  CAPACITY,
  TO_SELF_DELAY,
  type Commitment,
} from './channel'
import {
  ShachainStore,
  indexForCommitment,
  perCommitmentPoint,
  derivePubkey,
  derivePrivkey,
  revocationPubkey,
  revocationPrivkey,
  generateFromSeed,
} from './bolt3'
import { generationVectors, storageVectors, keyDerivationVectors } from './bolt3-vectors'
import { compressed, fromCompressed, mulG, numTo32, hex } from './secp'

const alice = makeParty('Alice')
const bob = makeParty('Bob')
const channelId = channelIdOf(alice, bob)

describe('the BOLT #3 derivations behind the channel', () => {
  const v = keyDerivationVectors()

  it('revocation keys reproduce BOLT #3 Appendix E', () => {
    const B = fromCompressed(v.basePoint)
    const P = fromCompressed(v.perCommitmentPoint)
    expect(hex(compressed(revocationPubkey(B, P)))).toBe(hex(v.revocationpubkey))
    expect(hex(numTo32(revocationPrivkey(v.baseSecret, v.perCommitmentSecret)))).toBe(hex(numTo32(v.revocationprivkey)))
  })

  it('delayed keys reproduce BOLT #3 Appendix E', () => {
    const B = fromCompressed(v.basePoint)
    const P = fromCompressed(v.perCommitmentPoint)
    expect(hex(compressed(derivePubkey(B, P)))).toBe(hex(v.localpubkey))
    expect(hex(numTo32(derivePrivkey(v.baseSecret, P)))).toBe(hex(numTo32(v.localprivkey)))
  })

  it('per-commitment secrets reproduce BOLT #3 Appendix D', () => {
    for (const g of generationVectors()) expect(hex(generateFromSeed(g.seed, g.index)), g.name).toBe(hex(g.output))
  })

  it('commitment n uses index 2^48 - 1 - n', () => {
    // BOLT #3: the first secret MUST be index 281474976710655, then the index decrements.
    expect(indexForCommitment(0)).toBe(281474976710655n)
    expect(indexForCommitment(1)).toBe(281474976710654n)
  })

  it('the store refuses a secret that does not derive the ones it holds (Appendix D storage)', () => {
    for (const s of storageVectors()) {
      const store = new ShachainStore()
      const results = s.steps.map((step) => store.insert(step.secret, step.index).ok)
      expect(results, s.name).toEqual(s.steps.map((step) => step.expectOk))
    }
  })
})

describe('building the channel', () => {
  it('each commitment is signed by both parties over its own digest', () => {
    for (const n of [0, 1, 2]) {
      for (const [holder, cp] of [[alice, bob], [bob, alice]] as const) {
        const c = buildCommitment(channelId, holder, cp, n)
        const { digest: _d, sigs: _s, ...body } = c
        expect(hex(commitmentDigest(body))).toBe(hex(c.digest))
        expect(schnorr.verify(c.sigs.Alice, c.digest, alice.fundingPubkey)).toBe(true)
        expect(schnorr.verify(c.sigs.Bob, c.digest, bob.fundingPubkey)).toBe(true)
        expect(c.toLocal.amount + c.toRemote.amount).toBe(CAPACITY)
      }
    }
  })

  it("the revocation key on Alice's commitment mixes Bob's basepoint with Alice's per-commitment point", () => {
    const c = buildCommitment(channelId, alice, bob, 1)
    const pcp = perCommitmentPoint(perCommitmentSecretOf(alice, 1))
    expect(hex(c.perCommitmentPoint)).toBe(hex(compressed(pcp)))
    expect(hex(c.toLocal.revocationPubkey)).toBe(hex(compressed(revocationPubkey(bob.revocationBasepoint, pcp))))
    // Neither basepoint alone produces it.
    expect(hex(c.toLocal.revocationPubkey)).not.toBe(hex(compressed(revocationPubkey(alice.revocationBasepoint, pcp))))
    expect(hex(c.toLocal.delayedPubkey)).toBe(hex(compressed(derivePubkey(alice.delayedBasepoint, pcp))))
    expect(c.toLocal.toSelfDelay).toBe(TO_SELF_DELAY)
  })

  it('a revealed secret that does not match its point is refused', () => {
    const store = new ShachainStore()
    const c0 = buildCommitment(channelId, alice, bob, 0)
    const wrong = perCommitmentSecretOf(alice, 1)
    const r = receiveRevocation(store, c0.perCommitmentPoint, wrong, 0, 'Alice')
    expect(r.matchesPoint).toBe(false)
    expect(r.stored).toBe(false)
    expect(store.lookup(indexForCommitment(0))).toBeNull()
    const ok = receiveRevocation(store, c0.perCommitmentPoint, perCommitmentSecretOf(alice, 0), 0, 'Alice')
    expect(ok.stored).toBe(true)
  })

  it('an all-zero secret is refused rather than treated as a point', () => {
    const c0 = buildCommitment(channelId, alice, bob, 0)
    const r = receiveRevocation(new ShachainStore(), c0.perCommitmentPoint, new Uint8Array(32), 0, 'Alice')
    expect(r.stored).toBe(false)
    expect(r.matchesPoint).toBe(false)
  })
})

describe('the chain model', () => {
  const c0 = buildCommitment(channelId, alice, bob, 0)
  const c2 = buildCommitment(channelId, alice, bob, 2)

  it('a commitment missing a valid signature is refused', () => {
    const forged: Commitment = { ...c0, sigs: { ...c0.sigs, Bob: schnorr.sign(c0.digest, alice.fundingSecret, new Uint8Array(32)) } }
    const r = broadcast(newChain(alice, bob), forged)
    expect(r.ok).toBe(false)
    expect(r.checks.find((k) => k.id === 'sig-Bob')!.ok).toBe(false)
    expect(r.checks.find((k) => k.id === 'sig-Alice')!.ok).toBe(true)
  })

  it('a tampered balance is refused', () => {
    // Alice edits her own commitment after Bob signed it.
    const tampered: Commitment = {
      ...c2,
      toLocal: { ...c2.toLocal, amount: 90_000 },
      toRemote: { ...c2.toRemote, amount: 10_000 },
    }
    const r = broadcast(newChain(alice, bob), tampered)
    expect(r.ok).toBe(false)
    expect(r.checks.find((k) => k.id === 'digest')!.ok).toBe(false)
  })

  it('outputs that do not add up to the capacity are refused, even when both sign them', () => {
    const { digest: _d, sigs: _s, ...body } = c2
    const bigger = { ...body, toLocal: { ...body.toLocal, amount: 30_000 } }
    const digest = commitmentDigest(bigger)
    const aux = new Uint8Array(32)
    const c: Commitment = {
      ...bigger,
      digest,
      sigs: { Alice: schnorr.sign(digest, alice.fundingSecret, aux), Bob: schnorr.sign(digest, bob.fundingSecret, aux) },
    }
    const r = broadcast(newChain(alice, bob), c)
    expect(r.checks.filter((k) => !k.ok).map((k) => k.id)).toEqual(['capacity'])
    expect(r.ok).toBe(false)
  })

  it('a second commitment cannot be broadcast', () => {
    const first = broadcast(newChain(alice, bob), c2)
    expect(first.ok).toBe(true)
    const chain = (first as { chain: ReturnType<typeof newChain> }).chain
    const second = broadcast(chain, c0)
    expect(second.ok).toBe(false)
    expect(second.checks.find((k) => k.id === 'funding-unspent')!.ok).toBe(false)
  })

  it('the delayed path waits for to_self_delay', () => {
    const b = broadcast(newChain(alice, bob), c2)
    if (!b.ok) throw new Error('setup')
    const sk = derivePrivkey(alice.delayedBasepointSecret, perCommitmentPoint(perCommitmentSecretOf(alice, 2)))
    const sig = signSweep(sk, c2, 'delayed', 'Alice')
    const early = spendToLocal(advance(b.chain, TO_SELF_DELAY - 1), 'delayed', 'Alice', sig)
    expect(early.ok).toBe(false)
    if (!early.ok) expect(early.reason).toMatch(/timelock/)
    expect(spendToLocal(advance(b.chain, TO_SELF_DELAY), 'delayed', 'Alice', sig).ok).toBe(true)
  })

  it('a sweep signed with the wrong key is refused', () => {
    const b = broadcast(newChain(alice, bob), c0)
    if (!b.ok) throw new Error('setup')
    // Bob signs the revocation path with his revocation BASEPOINT secret alone,
    // without the per-commitment secret: not the revocation key.
    const sig = signSweep(bob.revocationBasepointSecret, c0, 'revocation', 'Bob')
    const r = spendToLocal(b.chain, 'revocation', 'Bob', sig)
    expect(r.ok).toBe(false)
    // and a delayed-path sweep signed with Alice's basepoint secret, not the derived key
    const r2 = spendToLocal(advance(b.chain, TO_SELF_DELAY), 'delayed', 'Alice', signSweep(alice.delayedBasepointSecret, c0, 'delayed', 'Alice'))
    expect(r2.ok).toBe(false)
  })

  it("a stored secret that does not derive the output's revocation key is refused", () => {
    // Bob's store holds, at state 0's index, a secret that is NOT Alice's: inserted
    // directly, past receiveRevocation's point check. The derived key must then be
    // compared with the output and refused, never used to sign.
    const store = new ShachainStore()
    expect(store.insert(perCommitmentSecretOf(bob, 0), indexForCommitment(0)).ok).toBe(true)
    const k = derivePenaltyKey(bob, store, c0)
    expect(k.ok).toBe(false)
    if (!k.ok) expect(k.reason).toMatch(/not the revocation key/)
  })

  it('the penalty key is the revocation key on the output, and only for a revoked state', () => {
    const store = new ShachainStore()
    const c1 = buildCommitment(channelId, alice, bob, 1)
    expect(receiveRevocation(store, c0.perCommitmentPoint, perCommitmentSecretOf(alice, 0), 0, 'Alice').stored).toBe(true)
    const k0 = derivePenaltyKey(bob, store, c0)
    expect(k0.ok).toBe(true)
    if (k0.ok) expect(hex(compressed(mulG(k0.secret)))).toBe(hex(c0.toLocal.revocationPubkey))
    // state 1 has not been revoked yet: nothing to derive from
    const k1 = derivePenaltyKey(bob, store, c1)
    expect(k1.ok).toBe(false)
  })
})

describe('closing the channel: the three scenarios', () => {
  it('an honest close pays out the latest state', () => {
    const r = runChannel('honest')
    expect(r.broadcastState).toBe(2)
    expect(r.broadcastAccepted).toBe(true)
    expect(r.penalty.landed).toBe(false)
    expect(r.penalty.key.ok).toBe(false)
    expect(r.delayed.landed).toBe(true)
    expect(r.delayed.atHeight! - r.broadcastHeight).toBe(TO_SELF_DELAY)
    expect(r.final).toEqual({ Alice: 20_000, Bob: 80_000 })
    expect(r.final).toEqual(r.agreed)
  })

  it('a watching victim takes everything from a revoked broadcast', () => {
    const r = runChannel('watched')
    expect(r.broadcastState).toBe(0)
    expect(r.broadcastAccepted).toBe(true)
    expect(r.broadcastChecks.every((k) => k.ok)).toBe(true)
    expect(r.penalty.landed).toBe(true)
    expect(r.penalty.atHeight! - r.broadcastHeight).toBeLessThan(TO_SELF_DELAY)
    expect(r.delayed.landed).toBe(false)
    // all 100,000: Bob's own 30,000 plus the 70,000 Alice tried to take back
    expect(r.final).toEqual({ Alice: 0, Bob: CAPACITY })
  })

  it('an offline victim loses the difference once the delay has passed', () => {
    const r = runChannel('offline')
    expect(r.broadcastAccepted).toBe(true)
    expect(r.broadcastChecks.every((k) => k.ok)).toBe(true)
    expect(r.delayed.earlyAttempt?.landed).toBe(false)
    expect(r.delayed.landed).toBe(true)
    // Bob's key is correct, and it is too late.
    expect(r.penalty.key.ok).toBe(true)
    expect(r.penalty.landed).toBe(false)
    expect(r.penalty.atHeight!).toBeGreaterThan(r.delayed.atHeight!)
    // the revoked state 0 wins: 70/30 instead of the agreed 20/80
    expect(r.final).toEqual({ Alice: 70_000, Bob: 30_000 })
    expect(r.agreed).toEqual({ Alice: 20_000, Bob: 80_000 })
  })

  it('every revocation in the run was checked and stored', () => {
    const r = runChannel('honest')
    // two updates, each revoking one state on each side
    expect(r.revocations).toHaveLength(4)
    expect(r.revocations.every((x) => x.matchesPoint && x.stored)).toBe(true)
    expect(r.revocations.map((x) => `${x.revealedBy}:${x.stateNumber}`)).toEqual(['Alice:0', 'Bob:0', 'Alice:1', 'Bob:1'])
  })

  it('what the chain pays out is what the spent outputs hold', () => {
    const r = runChannel('watched')
    const chainless = settled(newChain(alice, bob))
    expect(chainless).toEqual({ Alice: 0, Bob: 0 })
    expect(r.final.Alice + r.final.Bob).toBe(CAPACITY)
  })

  it('the broadcast checks cannot tell a revoked state from the current one', () => {
    // The scoped negative claim: identical check results for state 0 and state 2.
    const ids = (c: Commitment) => broadcastChecks(newChain(alice, bob), c).map((k) => `${k.id}:${k.ok}`)
    expect(ids(buildCommitment(channelId, alice, bob, 0))).toEqual(ids(buildCommitment(channelId, alice, bob, 2)))
    expect(ids(buildCommitment(channelId, alice, bob, 0)).every((s) => s.endsWith(':true'))).toBe(true)
  })
})
