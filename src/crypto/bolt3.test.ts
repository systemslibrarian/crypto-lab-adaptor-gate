// BOLT #3 Appendix D and Appendix E, run as known-answer tests.
//
// The expected values are parsed out of the vendored specification text
// (src/vectors/bolt3-appendix-d-e.md), never typed in here from this lab's output.
// The first block pins that text and re-measures its shape, the way bip340-kat.test.ts
// pins the BIP-340 CSV, so a re-fetch that changes it fails loudly.

import { describe, it, expect } from 'vitest'
import { createHash } from 'node:crypto'
import {
  BOLT3_TEXT,
  BOLT3_EXCERPT_SHA256,
  generationVectors,
  storageVectors,
  keyDerivationVectors,
} from './bolt3-vectors'
import {
  perCommitmentPoint,
  derivePubkey,
  derivePrivkey,
  revocationPubkey,
  revocationPrivkey,
  generateFromSeed,
  whereToPutSecret,
  indexForCommitment,
  FIRST_INDEX,
  ShachainStore,
} from './bolt3'
import { sha256 } from '@noble/hashes/sha2.js'
import { compressed, fromCompressed, mulG, mul, mod, bytesToNum, concatBytes, numTo32, hex, CryptoInputError } from './secp'

describe('the vendored BOLT #3 excerpt', () => {
  it('is byte-identical to the pinned text and has the measured shape', () => {
    expect(createHash('sha256').update(BOLT3_TEXT).digest('hex')).toBe(BOLT3_EXCERPT_SHA256)
    expect(generationVectors()).toHaveLength(5)
    const storage = storageVectors()
    expect(storage).toHaveLength(9)
    // one fully correct sequence of 8 inserts, then 8 sequences that each end in ERROR
    expect(storage[0].steps).toHaveLength(8)
    expect(storage[0].steps.every((s) => s.expectOk)).toBe(true)
    for (const v of storage.slice(1)) {
      expect(v.steps.at(-1)!.expectOk).toBe(false)
      expect(v.steps.slice(0, -1).every((s) => s.expectOk)).toBe(true)
    }
  })
})

describe('BOLT #3 Appendix D: per-commitment secret generation', () => {
  for (const v of generationVectors()) {
    it(`generate_from_seed: ${v.name}`, () => {
      expect(hex(generateFromSeed(v.seed, v.index))).toBe(hex(v.output))
    })
  }

  it('the first commitment uses index 2^48 - 1 and the index counts down', () => {
    expect(FIRST_INDEX).toBe(281474976710655n)
    expect(indexForCommitment(0)).toBe(281474976710655n)
    expect(indexForCommitment(2)).toBe(281474976710653n)
    expect(() => indexForCommitment(-1)).toThrow(CryptoInputError)
  })

  it('where_to_put_secret counts trailing zero bits, 48 for index 0', () => {
    expect(whereToPutSecret(1n)).toBe(0)
    expect(whereToPutSecret(8n)).toBe(3)
    expect(whereToPutSecret(0n)).toBe(48)
  })
})

describe('BOLT #3 Appendix D: compact storage', () => {
  for (const v of storageVectors()) {
    it(`insert_secret: ${v.name}`, () => {
      const store = new ShachainStore()
      for (const s of v.steps) {
        const r = store.insert(s.secret, s.index)
        expect(r.ok, `insert at ${s.index}`).toBe(s.expectOk)
      }
    })
  }

  it('an older secret is derived from the store after the correct sequence', () => {
    const store = new ShachainStore()
    const correct = storageVectors()[0]
    for (const s of correct.steps) expect(store.insert(s.secret, s.index).ok).toBe(true)
    // 8 inserts collapse into 4 buckets
    expect(store.size).toBe(4)
    for (const s of correct.steps) expect(hex(store.lookup(s.index)!)).toBe(hex(s.secret))
    // nothing below what was received can be answered
    expect(store.lookup(correct.steps.at(-1)!.index - 1n)).toBeNull()
  })
})

describe('BOLT #3 Appendix E: key derivation', () => {
  const v = keyDerivationVectors()

  it('the published points are the published secrets times G', () => {
    expect(hex(compressed(mulG(v.baseSecret)))).toBe(hex(v.basePoint))
    expect(hex(compressed(perCommitmentPoint(v.perCommitmentSecret)))).toBe(hex(v.perCommitmentPoint))
  })

  it('derivation of pubkey from basepoint and per_commitment_point', () => {
    const pk = derivePubkey(fromCompressed(v.basePoint), fromCompressed(v.perCommitmentPoint))
    expect(hex(compressed(pk))).toBe(hex(v.localpubkey))
  })

  it('derivation of private key from basepoint secret and per_commitment_secret', () => {
    const sk = derivePrivkey(v.baseSecret, fromCompressed(v.perCommitmentPoint))
    expect(hex(numTo32(sk))).toBe(hex(numTo32(v.localprivkey)))
  })

  it('derivation of revocation pubkey from basepoint and per_commitment_point', () => {
    const rk = revocationPubkey(fromCompressed(v.basePoint), fromCompressed(v.perCommitmentPoint))
    expect(hex(compressed(rk))).toBe(hex(v.revocationpubkey))
  })

  it('derivation of revocation secret from basepoint_secret and per_commitment_secret', () => {
    const sk = revocationPrivkey(v.baseSecret, v.perCommitmentSecret)
    expect(hex(numTo32(sk))).toBe(hex(numTo32(v.revocationprivkey)))
    // and the two halves of the construction agree with each other
    expect(hex(compressed(mulG(sk)))).toBe(hex(v.revocationpubkey))
  })

  it('using one hash order for both terms does not reproduce Appendix E', () => {
    // The two SHA256 inputs are the same two points in opposite orders. A derivation
    // that hashed (basepoint || point) for both terms would look right and be wrong.
    const B = fromCompressed(v.basePoint)
    const P = fromCompressed(v.perCommitmentPoint)
    const h = mod(bytesToNum(sha256(concatBytes(v.basePoint, v.perCommitmentPoint))))
    const wrong = mul(B, h).add(mul(P, h))
    expect(hex(compressed(wrong))).not.toBe(hex(v.revocationpubkey))
    // and the right pair of hashes, computed here, does
    const h2 = mod(bytesToNum(sha256(concatBytes(v.perCommitmentPoint, v.basePoint))))
    expect(hex(compressed(mul(B, h).add(mul(P, h2))))).toBe(hex(v.revocationpubkey))
  })
})
