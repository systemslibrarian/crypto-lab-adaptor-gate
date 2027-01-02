// BOLT #3 key derivation and per-commitment secrets, for the Channel exhibit.
//
// Everything here follows lightning/bolts 03-transactions.md at commit
// 191462825ae341f0a27098765c075f01ca9bc6c2, sections "Key Derivation",
// "`revocationpubkey` Derivation", "Per-commitment Secret Requirements" and
// "Efficient Per-commitment Secret Storage". The published test vectors for all of it
// (Appendix D and Appendix E) are vendored byte-for-byte in
// src/vectors/bolt3-appendix-d-e.md and run by bolt3.test.ts and by the page.
//
// BOLT #3 hashes points in their 33-byte compressed SEC encoding and treats every
// SHA256 output as a scalar. The curve work goes through the chokepoint in ./secp.ts.

import { sha256 } from '@noble/hashes/sha2.js'
import {
  N,
  G,
  mod,
  mulG,
  mul,
  bytesToNum,
  numTo32,
  concatBytes,
  assertNotIdentity,
  assertScalar,
  compressed,
  fromCompressed,
  CryptoInputError,
  type Pt,
} from './secp'

/** SHA256(a || b) read as a scalar mod n, as BOLT #3 uses it in every derivation. */
function tweak(a: Pt, b: Pt): bigint {
  return mod(bytesToNum(sha256(concatBytes(compressed(a), compressed(b)))))
}

/** per_commitment_point = per_commitment_secret * G. */
export function perCommitmentPoint(perCommitmentSecret: Uint8Array): Pt {
  if (perCommitmentSecret.length !== 32) throw new CryptoInputError('a per-commitment secret is 32 bytes')
  return mulG(bytesToNum(perCommitmentSecret), 'per-commitment secret')
}

/** pubkey = basepoint + SHA256(per_commitment_point || basepoint) * G. */
export function derivePubkey(basepoint: Pt, perCommitmentPt: Pt): Pt {
  assertNotIdentity(basepoint, 'basepoint')
  assertNotIdentity(perCommitmentPt, 'per-commitment point')
  return assertNotIdentity(basepoint.add(mulG(tweak(perCommitmentPt, basepoint), 'tweak')), 'derived pubkey')
}

/** privkey = basepoint_secret + SHA256(per_commitment_point || basepoint). */
export function derivePrivkey(basepointSecret: bigint, perCommitmentPt: Pt): bigint {
  const basepoint = mulG(basepointSecret, 'basepoint secret')
  return assertScalar(mod(basepointSecret + tweak(perCommitmentPt, basepoint)), 'derived privkey')
}

/**
 * revocationpubkey = revocation_basepoint * SHA256(revocation_basepoint || per_commitment_point)
 *                  + per_commitment_point * SHA256(per_commitment_point || revocation_basepoint)
 *
 * The basepoint belongs to the party who will PUNISH; the per-commitment point belongs
 * to the party whose commitment this is. Neither alone knows the private key.
 */
export function revocationPubkey(revocationBasepoint: Pt, perCommitmentPt: Pt): Pt {
  const a = mul(revocationBasepoint, tweak(revocationBasepoint, perCommitmentPt), 'revocation tweak')
  const b = mul(perCommitmentPt, tweak(perCommitmentPt, revocationBasepoint), 'per-commitment tweak')
  return assertNotIdentity(a.add(b), 'revocationpubkey')
}

/**
 * revocationprivkey = revocation_basepoint_secret * SHA256(revocation_basepoint || per_commitment_point)
 *                   + per_commitment_secret * SHA256(per_commitment_point || revocation_basepoint)
 *
 * Computable only by someone holding BOTH secrets -- which is exactly the punisher
 * after the commitment's owner has handed over its per-commitment secret.
 */
export function revocationPrivkey(revocationBasepointSecret: bigint, perCommitmentSecret: Uint8Array): bigint {
  const basepoint = mulG(revocationBasepointSecret, 'revocation basepoint secret')
  const pcs = assertScalar(bytesToNum(perCommitmentSecret), 'per-commitment secret')
  const pcp = mulG(pcs, 'per-commitment secret')
  return assertScalar(
    mod(revocationBasepointSecret * tweak(basepoint, pcp) + pcs * tweak(pcp, basepoint)),
    'revocationprivkey',
  )
}

// ---------------------------------------------------------------------------
// Per-commitment secrets: generate_from_seed and the compact store ("shachain").
// ---------------------------------------------------------------------------

/** The first commitment uses index 2^48 - 1 and the index counts DOWN from there. */
export const FIRST_INDEX = (1n << 48n) - 1n

/** Commitment number n uses index 2^48 - 1 - n. */
export function indexForCommitment(n: number): bigint {
  if (!Number.isInteger(n) || n < 0) throw new CryptoInputError('commitment number must be a non-negative integer')
  return FIRST_INDEX - BigInt(n)
}

/** "flip(B) in P": alternate the (B mod 8) bit of the (B div 8) byte. */
function flip(p: Uint8Array, b: number): void {
  p[b >> 3] ^= 1 << (b & 7)
}

/** derive_secret(base, bits, I): the generalisation generate_from_seed is the 48-bit case of. */
export function deriveSecret(base: Uint8Array, bits: number, index: bigint): Uint8Array {
  let p: Uint8Array = Uint8Array.from(base)
  for (let b = bits - 1; b >= 0; b--) {
    if ((index >> BigInt(b)) & 1n) {
      flip(p, b)
      p = sha256(p)
    }
  }
  return p
}

/** generate_from_seed(seed, I). */
export function generateFromSeed(seed: Uint8Array, index: bigint): Uint8Array {
  if (seed.length !== 32) throw new CryptoInputError('a shachain seed is 32 bytes')
  if (index < 0n || index > FIRST_INDEX) throw new CryptoInputError('index must be in [0, 2^48 - 1]')
  return deriveSecret(seed, 48, index)
}

/** where_to_put_secret(I): the number of trailing zero bits, 48 for I = 0. */
export function whereToPutSecret(index: bigint): number {
  for (let b = 0; b < 48; b++) if ((index >> BigInt(b)) & 1n) return b
  return 48
}

export type InsertResult = { ok: true; bucket: number } | { ok: false; reason: string }

/**
 * The receiver's compact store of the secrets its counterparty revealed: at most 49
 * (secret, index) pairs. insert() runs BOLT #3's double-check -- every secret already
 * held must be derivable from the new one -- and refuses the insert otherwise.
 */
export class ShachainStore {
  private known: ({ index: bigint; secret: Uint8Array } | undefined)[] = []

  insert(secret: Uint8Array, index: bigint): InsertResult {
    if (secret.length !== 32) return { ok: false, reason: 'a per-commitment secret is 32 bytes' }
    const bucket = whereToPutSecret(index)
    for (let b = 0; b < bucket; b++) {
      const k = this.known[b]
      if (!k) continue
      const derived = deriveSecret(secret, bucket, k.index)
      if (!bytesEqual(derived, k.secret)) {
        return { ok: false, reason: `the secret for index ${index} does not derive the one already held for index ${k.index}` }
      }
    }
    this.known[bucket] = { index, secret: Uint8Array.from(secret) }
    return { ok: true, bucket }
  }

  /** derive_old_secret(I): null when no received secret can derive it. */
  lookup(index: bigint): Uint8Array | null {
    for (let b = 0; b < this.known.length; b++) {
      const k = this.known[b]
      if (!k) continue
      const mask = ~((1n << BigInt(b)) - 1n) & FIRST_INDEX
      if ((index & mask) === k.index) return deriveSecret(k.secret, b, index)
    }
    return null
  }

  get size(): number {
    return this.known.filter(Boolean).length
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
  return d === 0
}

export { N, G, numTo32, fromCompressed }
