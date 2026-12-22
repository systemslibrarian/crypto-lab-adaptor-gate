import { readFileSync } from 'node:fs'
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments'
import { describe, expect, it } from 'vitest'

import { adapt, adaptorPoint, preSignatureAsBytes, preVerify } from '../crypto/adaptor'
import { createLedger } from '../crypto/ledger'
import { N, bytesToNum, concatBytes, fromHex, hex, liftX, mod, mulG, numTo32 } from '../crypto/secp'
import type { SumParity } from '../crypto/types'
import {
  INFO_LIMIT,
  SECRET_BYTES,
  SIGNATURE_BYTES,
  buildSwap,
  createAdaptorChallenge,
  evaluateCompletion,
  evaluateSecret,
  explainCompletion,
  explainSecret,
  randomInputs,
  readAnswer,
  type AdaptorExercise,
  type Swap,
  type SwapInputs,
} from './adaptor-secret'

/** Rows copied from the published BIP-340 vector file (see `source` in the fixture). */
interface Row {
  index: number
  secret_key: string
  public_key: string
  message: string
  signature: string
  valid: boolean
}
const { rows } = JSON.parse(
  readFileSync(new URL('../../python/fixtures/adaptor-secret.json', import.meta.url), 'utf8'),
) as { rows: Row[] }
const row = (index: number): Row => rows.find((candidate) => candidate.index === index)!
const signers = rows.filter((candidate) => candidate.secret_key !== '')
const num = (text: string): bigint => BigInt(`0x${text}`)

type PreInfo = { R: Uint8Array; sum_x: Uint8Array; parity: SumParity; s_hat: Uint8Array }
type Info = {
  T: Uint8Array
  ledger_b: { pre_signature: PreInfo; signature: Uint8Array }
  ledger_a: { pre_signature: PreInfo; public_key: Uint8Array; message: string }
}
const info = async (game: StudentGame<Uint8Array>): Promise<Info> => await game.oracles.info(null) as unknown as Info

/** The worked idea, with the sign of each step open so that the tests can get it wrong on purpose. */
const extractWith = (given: Info, parity: SumParity): bigint => {
  const difference = bytesToNum(given.ledger_b.signature.slice(32)) - bytesToNum(given.ledger_b.pre_signature.s_hat)
  return mod(parity === 'even' ? difference : -difference)
}
const completeWith = (given: Info, t: bigint, parity: SumParity): Uint8Array => {
  const { sum_x, s_hat } = given.ledger_a.pre_signature
  return concatBytes(sum_x, numTo32(mod(bytesToNum(s_hat) + (parity === 'even' ? t : -t))))
}
const solve = (given: Info, exercise: AdaptorExercise): Uint8Array => {
  const t = extractWith(given, given.ledger_b.pre_signature.parity)
  return exercise === 'extract-secret' ? numTo32(t) : completeWith(given, t, given.ledger_a.pre_signature.parity)
}

/** Four swaps that cover every pair of parities, found by changing one input only. */
const fixedInputs = (number: number): SwapInputs => ({
  aliceKey: fromHex(row(1).secret_key),
  bobKey: fromHex(row(2).secret_key),
  t: num(row(3).secret_key),
  auxA: numTo32(1n),
  auxB: numTo32(2n),
  swapNumber: number.toString(16).padStart(8, '0'),
})
let found: Map<string, Swap> | null = null
function swaps(): Map<string, Swap> {
  if (found) return found
  const cases = new Map<string, Swap>()
  for (let number = 0; cases.size < 4; number += 1) {
    if (number === 64) throw new Error('no swap found for some pair of parities')
    const swap = buildSwap(fixedInputs(number))
    const key = `${swap.preB.parity}/${swap.preA.parity}`
    if (!cases.has(key)) cases.set(key, swap)
  }
  found = cases
  return cases
}
const swapWith = (parities: string): Swap => swaps().get(parities)!

/** A swap whose completed signature for ledger A is a published one: ŝ is that s with t taken out. */
function publishedSwap(index: number, parity: SumParity): { swap: Swap; signature: Uint8Array } {
  const base = swapWith(`even/${parity}`)
  const signature = fromHex(row(index).signature)
  const s = bytesToNum(signature.slice(32))
  const message = new TextDecoder().decode(fromHex(row(index).message))
  const preA = { ...base.preA, sumX: signature.slice(0, 32), sHat: mod(parity === 'even' ? s - base.t : s + base.t) }
  return { swap: { ...base, preA, ledgerA: createLedger('A', fromHex(row(index).public_key), '0.10 units', message) }, signature }
}

describe('Adaptor secret Challenge', () => {
  it('pins the contract and discloses what Bob knows, nothing else', async () => {
    expect({ SECRET_BYTES, SIGNATURE_BYTES, INFO_LIMIT }).toEqual({ SECRET_BYTES: 32, SIGNATURE_BYTES: 64, INFO_LIMIT: 8 })
    for (const swap of swaps().values()) {
      const pre = ({ rx, sumX, parity, sHat }: Swap['preA']): unknown => ({ R: rx, sum_x: sumX, parity, s_hat: numTo32(sHat) })
      const shared = { T: swap.Tx, ledger_b: { pre_signature: pre(swap.preB), signature: swap.signatureB } }
      expect(await info(createAdaptorChallenge('extract-secret', { swap }))).toEqual(shared)
      const all = await info(createAdaptorChallenge('complete-signature', { swap }))
      expect(all).toEqual({
        ...shared,
        ledger_a: { pre_signature: pre(swap.preA), public_key: swap.ledgerA.output.lockedTo, message: swap.ledgerA.output.spendMessage },
      })
      expect(all.ledger_a.message).toMatch(/^Ledger A: 0\.10 units, Alice to Bob, swap [0-9a-f]{8}$/)
      // Neither the secret nor its negative is anywhere in the values.
      const shown = JSON.stringify(all, (_key, value: unknown) => value instanceof Uint8Array ? hex(value) : value)
      for (const secret of [swap.t, N - swap.t, num(row(1).secret_key), num(row(2).secret_key)]) {
        expect(shown).not.toContain(hex(numTo32(secret)))
      }
    }
  })

  it('judges the published BIP-340 key pairs and signatures as the standard does', () => {
    // A published secret key and its x-only public key are a pair (t, T). One sign of it gives T, the other gives -T.
    expect(signers).toHaveLength(8)
    const base = swapWith('even/even')
    for (const { secret_key, public_key } of signers) {
      const swap = { ...base, Tx: fromHex(public_key) }
      const [plain, negative] = [num(secret_key), N - num(secret_key)].map((value) => evaluateSecret(numTo32(value), swap))
      expect([plain!.won, negative!.won].sort()).toEqual([false, true])
      expect(plain!.matchesMinusT).toBe(negative!.won)
      expect(negative!.matchesMinusT).toBe(plain!.won)
      // The lab's own choice of sign is the winning one.
      expect(evaluateSecret(numTo32(adaptorPoint(num(secret_key)).t), swap).won).toBe(true)
    }
    // Rows 15 to 17 sign messages that are plain text, so they fit the ledger as they are.
    for (const index of [15, 16, 17]) {
      for (const parity of ['even', 'odd'] as const) {
        const { swap, signature } = publishedSwap(index, parity)
        expect(hex(adapt(swap.preA, swap.t).signature)).toBe(row(index).signature)
        expect(evaluateCompletion(signature, swap)).toMatchObject({ accepted: true, won: true, parityA: parity })
        expect(evaluateCompletion(preSignatureAsBytes(swap.preA), swap).won).toBe(false)
      }
    }
  })

  it('builds an honest swap: both pre-signatures pass the lab’s own check, and Alice’s publication is public', () => {
    for (const [key, swap] of swaps()) {
      const text = new TextEncoder()
      expect(preVerify(swap.preA, swap.ledgerA.output.lockedTo, text.encode(swap.ledgerA.output.spendMessage), swap.Tx).ok, key).toBe(true)
      // Bob's pre-signature too: his own key, the message of ledger B with this swap's number, and the same T.
      const messageB = `Ledger B: 1500 units, Bob to Alice, swap ${swap.ledgerA.output.spendMessage.slice(-8)}`
      expect(preVerify(swap.preB, fromHex(row(2).public_key), text.encode(messageB), swap.Tx).ok, key).toBe(true)
      expect(hex(swap.ledgerA.output.lockedTo)).toBe(row(1).public_key)
      expect(hex(swap.Tx)).toBe(row(3).public_key)
      expect(mulG(swap.t, 't').equals(liftX(swap.Tx))).toBe(true)
      expect(hex(swap.signatureB)).toBe(hex(adapt(swap.preB, swap.t).signature))
      expect(swap.ledgerA.spend).toBeNull()
    }
  })

  it('is won in every parity case by the program that follows the sign', async () => {
    for (const exercise of ['extract-secret', 'complete-signature'] as const) {
      for (const swap of [...swaps().values(), undefined, undefined]) {
        const game = createAdaptorChallenge(exercise, swap ? { swap } : {})
        const outcome = await game.finish(game.parseResult(solve(await info(game), exercise)))
        expect(outcome.won, exercise).toBe(true)
      }
    }
  })

  it('is won only in the matching parity cases by programs that ignore a sign', () => {
    for (const [key, swap] of swaps()) {
      const [b, a] = key.split('/') as [SumParity, SumParity]
      const given = {
        T: swap.Tx,
        ledger_b: { pre_signature: { s_hat: numTo32(swap.preB.sHat) }, signature: swap.signatureB },
        ledger_a: { pre_signature: { sum_x: swap.preA.sumX, s_hat: numTo32(swap.preA.sHat) } },
      } as unknown as Info
      const always = extractWith(given, 'even')
      expect(evaluateSecret(numTo32(always), swap).won, key).toBe(b === 'even')
      // Two ignored signs cancel each other when both nonce sums have the same parity.
      expect(evaluateCompletion(completeWith(given, always, 'even'), swap).won, key).toBe(a === b)
      // One ignored sign is right only when that step has an even sum.
      expect(evaluateCompletion(completeWith(given, always, a), swap).won, key).toBe(b === 'even')
      expect(evaluateCompletion(completeWith(given, extractWith(given, b), 'even'), swap).won, key).toBe(a === 'even')
    }
  })

  it('gives nothing to programs without the idea', async () => {
    for (const swap of swaps().values()) {
      const given = await info(createAdaptorChallenge('complete-signature', { swap }))
      const { pre_signature: b, signature } = given.ledger_b
      const guesses = [given.T, b.R, b.sum_x, b.s_hat, signature.slice(0, 32), signature.slice(32), numTo32(1n), numTo32(N - 1n), new Uint8Array(32), new Uint8Array(32).fill(255)]
      for (const guess of guesses) expect(evaluateSecret(guess, swap).won).toBe(false)
      const a = given.ledger_a.pre_signature
      for (const guess of [concatBytes(a.sum_x, a.s_hat), signature, concatBytes(a.sum_x, signature.slice(32)), concatBytes(a.R, a.s_hat), new Uint8Array(64)]) {
        expect(evaluateCompletion(guess, swap).won).toBe(false)
      }
    }
  })

  it('makes new keys, a new secret, new nonces and new messages for every game', async () => {
    const [first, second] = [randomInputs(), randomInputs()]
    for (const name of ['aliceKey', 'bobKey', 'auxA', 'auxB'] as const) {
      expect(first[name]).toHaveLength(32)
      expect(hex(first[name]), name).not.toBe(hex(second[name]))
    }
    expect(hex(first.aliceKey)).not.toBe(hex(first.bobKey))
    expect(hex(first.auxA)).not.toBe(hex(first.auxB))
    expect(first.t).not.toBe(second.t)
    expect(first.swapNumber).toMatch(/^[0-9a-f]{8}$/)
    expect(first.swapNumber).not.toBe(second.swapNumber)
    const [a, b] = [await info(createAdaptorChallenge('complete-signature')), await info(createAdaptorChallenge('complete-signature'))]
    expect(hex(a.T)).not.toBe(hex(b.T))
    // An answer made for one game loses in the next one.
    const next = createAdaptorChallenge('extract-secret')
    expect((await next.finish(next.parseResult(solve(a, 'extract-secret')))).won).toBe(false)
  })

  it('uses each random input of a game in the right place', () => {
    const shown = ({ preA, preB, Tx, ledgerA }: Swap): Record<string, string> => ({
      T: hex(Tx), RA: hex(preA.rx), RB: hex(preB.rx), sB: hex(numTo32(preB.sHat)), keyA: hex(ledgerA.output.lockedTo), messageA: ledgerA.output.spendMessage,
    })
    const inputs = fixedInputs(0)
    const base = shown(buildSwap(inputs))
    const changedBy = (change: Partial<SwapInputs>): string[] => {
      const next = shown(buildSwap({ ...inputs, ...change }))
      return Object.keys(base).filter((name) => base[name] !== next[name])
    }
    const other = numTo32(9n)
    expect(changedBy({})).toEqual([])
    expect(changedBy({ auxA: other })).toEqual(['RA'])
    expect(changedBy({ auxB: other })).toEqual(['RB', 'sB'])
    expect(changedBy({ aliceKey: other })).toEqual(['RA', 'keyA'])
    expect(changedBy({ bobKey: other })).toEqual(['RB', 'sB'])
    expect(changedBy({ t: 9n })).toEqual(['T', 'RA', 'RB', 'sB'])
    expect(changedBy({ swapNumber: 'ffffffff' })).toEqual(['RA', 'RB', 'sB', 'messageA'])
  })

  it('needs a number from 1 to n - 1 whose point is T itself, each on its own', () => {
    // Row 0 has the secret key 3, so 3 + n still fits into 32 bytes and has the same point.
    const swap = { ...swapWith('even/even'), Tx: fromHex(row(0).public_key) }
    const judge = (value: bigint): unknown => {
      const { inRange, matchesT, matchesMinusT, won } = evaluateSecret(numTo32(value), swap)
      return { inRange, matchesT, matchesMinusT, won }
    }
    expect(judge(3n)).toEqual({ inRange: true, matchesT: true, matchesMinusT: false, won: true })
    expect(judge(3n + N)).toEqual({ inRange: false, matchesT: true, matchesMinusT: false, won: false })
    expect(judge(N - 3n)).toEqual({ inRange: true, matchesT: false, matchesMinusT: true, won: false })
    expect(judge(4n)).toEqual({ inRange: true, matchesT: false, matchesMinusT: false, won: false })
    expect(judge(N - 1n)).toMatchObject({ inRange: true, won: false })
    for (const value of [0n, N]) expect(judge(value)).toEqual({ inRange: false, matchesT: false, matchesMinusT: false, won: false })
  })

  it('needs a signature that ledger A accepts for its own key and message', () => {
    const { swap, signature } = publishedSwap(17, 'odd')
    const other = { ...swap, ledgerA: createLedger('A', swap.ledgerA.output.lockedTo, '0.10 units', 'another message') }
    expect(evaluateCompletion(signature, other)).toMatchObject({ accepted: false, won: false })
    const otherKey = { ...swap, ledgerA: createLedger('A', fromHex(row(1).public_key), '0.10 units', swap.ledgerA.output.spendMessage) }
    expect(evaluateCompletion(signature, otherKey).won).toBe(false)
    const flipped = signature.slice()
    flipped[63]! ^= 1
    expect(evaluateCompletion(flipped, swap).won).toBe(false)
  })

  it('names what went wrong with a returned secret', () => {
    const even = swapWith('even/odd')
    const odd = swapWith('odd/even')
    const say = (value: bigint, swap: Swap): string => Object.values(explainSecret(evaluateSecret(numTo32(value), swap))).join(' | ')
    expect(say(even.t, even)).toMatch(/^Secret extracted: t·G = T \| On ledger B, R \+ T had an even y in this game\./)
    expect(say(odd.t, odd)).toContain('R + T had an odd y')
    expect(say(N - odd.t, odd)).toMatch(/^Right number, wrong sign \| You returned n − t\..* R \+ T had an odd y/)
    expect(say(N - even.t, even)).toContain('R + T had an even y')
    for (const value of [0n, N, N + 1n]) expect(say(value, even)).toMatch(/^This number cannot be the secret \| /)
    // The range comes first: 3 + n has the right point and is still refused for its size.
    expect(say(3n + N, { ...even, Tx: fromHex(row(0).public_key) })).toMatch(/^This number cannot be the secret \| /)
    expect(say(5n, even)).toMatch(/^Not the secret behind T \| Your number times G is not the point T\./)
  })

  it('names what went wrong with a returned signature', () => {
    const swap = swapWith('odd/even')
    const say = (answer: Uint8Array, given = swap): string => Object.values(explainCompletion(evaluateCompletion(answer, given))).join(' | ')
    const right = adapt(swap.preA, swap.t).signature
    const wrong = adapt({ ...swap.preA, parity: 'odd' }, swap.t).signature
    expect(say(right)).toMatch(/^Ledger A accepted your signature \| .* odd y on ledger B and an even y on ledger A in this game\.$/)
    expect(say(swap.signatureB)).toMatch(/^This signature is already on ledger B \| /)
    expect(say(preSignatureAsBytes(swap.preA))).toMatch(/^This is still the pre-signature \| /)
    expect(say(concatBytes(swap.preB.sumX, right.slice(32)))).toMatch(/^The first 32 bytes are not x\(R \+ T\) \| /)
    expect(say(wrong)).toMatch(/^Right secret, wrong sign \| .* odd y on ledger B and an even y on ledger A in this game\./)
    expect(say(concatBytes(swap.preA.sumX, numTo32(7n)))).toMatch(/^Ledger A refused this signature \| .* The first 32 bytes are right\. The last 32 bytes are not the s that you get when you put the secret t into ŝ\.$/)
  })

  it('refuses wrong types, wrong lengths, arguments to info() and a ninth call', async () => {
    for (const [exercise, bytes, hint] of [
      ['extract-secret', 32, 'the secret t as one bytes value of 32 bytes. End your function with, for example: return t.to_bytes(32, "big")'],
      ['complete-signature', 64, 'the completed signature as one bytes value of 64 bytes. End your function with, for example: return sum_x + s.to_bytes(32, "big")'],
    ] as const) {
      for (const raw of [null, 7, 'text', true, [1, 2], { message: new Uint8Array(32), tag: new Uint8Array(32) }]) {
        expect(() => readAnswer(raw, exercise)).toThrow(`recover(oracle) must return ${hint}`)
      }
      for (const length of [0, bytes - 1, bytes + 1]) {
        expect(() => createAdaptorChallenge(exercise).parseResult(new Uint8Array(length))).toThrow(`must be exactly ${bytes} bytes, but you returned ${length}.`)
      }
      expect(createAdaptorChallenge(exercise).parseResult(new Uint8Array(bytes))).toHaveLength(bytes)
    }
    for (const empty of [null, undefined, []]) {
      expect(await createAdaptorChallenge('extract-secret').oracles.info(empty as never)).toHaveProperty('T')
    }
    for (const argument of ['T', 0, false, {}, [null], new Uint8Array(0)]) {
      await expect((async () => createAdaptorChallenge('extract-secret').oracles.info(argument as never))()).rejects.toThrow('nothing between the parentheses')
    }
    const game = createAdaptorChallenge('extract-secret')
    for (let call = 0; call < INFO_LIMIT; call += 1) await info(game)
    await expect((async () => info(game))()).rejects.toThrow('at most 8 calls')
  })

  it('records the evidence of a finished game', async () => {
    const swap = swapWith('odd/even')
    const shared = { T: hex(swap.Tx), secret: hex(numTo32(swap.t)), ledger_b_parity: 'odd' }
    const play = async (exercise: AdaptorExercise, answer: Uint8Array): Promise<unknown> => {
      const game = createAdaptorChallenge(exercise, { swap })
      return (await game.finish(game.parseResult(answer))).record
    }
    const minus = numTo32(N - swap.t)
    expect(await play('extract-secret', numTo32(swap.t))).toMatchObject({ ...shared, exercise: 'extract-secret', returned: hex(numTo32(swap.t)), in_range: true, times_g_is_T: true, times_g_is_minus_T: false })
    expect(await play('extract-secret', minus)).toMatchObject({ ...shared, returned: hex(minus), in_range: true, times_g_is_T: false, times_g_is_minus_T: true })
    const right = adapt(swap.preA, swap.t).signature
    expect(await play('complete-signature', right)).toMatchObject({ ...shared, exercise: 'complete-signature', returned: hex(right), ledger_a_parity: 'even', ledger_a: 'accept', ledger_a_reason: null })
    expect(await play('complete-signature', swap.signatureB)).toMatchObject({ ledger_a: 'reject', ledger_a_reason: expect.stringContaining('not a valid BIP-340 signature') })
  })
})
