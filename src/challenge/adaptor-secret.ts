/**
 * Challenge game: be Bob in the lab's own cross-ledger swap.
 *
 * Alice has completed Bob's pre-signature with her secret t and published the signature on
 * ledger B. In `extract-secret` the student returns t. In `complete-signature` the student uses
 * t to complete Alice's pre-signature and returns the signature that ledger A must accept.
 * This is the purpose of an adaptor signature and not a break of one.
 *
 * Every game makes new keys, a new t, new nonces and a new swap number, and builds the swap with
 * the lab's own `adaptorPoint`, `preSign`, `adapt` and ledger code. The answers are judged by the
 * lab's own curve functions and by ledger A, whose only rule is the library's unmodified BIP-340
 * verify. Nothing here re-implements those rules.
 */

import { schnorr } from '@noble/curves/secp256k1.js'
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments'

import { adapt, adaptorPoint, eqBytes, preSign, preSignatureAsBytes } from '../crypto/adaptor'
import { createLedger, publishSpend, readPublishedSignature, type LedgerState } from '../crypto/ledger'
import { N, bytesToNum, hex, liftX, mod, mulG, normaliseSecret, numTo32 } from '../crypto/secp'
import type { PreSignature, SumParity, XOnly } from '../crypto/types'

export type AdaptorExercise = 'extract-secret' | 'complete-signature'

/** The secret t: a whole number from 1 to n - 1, most significant byte first. */
export const SECRET_BYTES = 32
/** A BIP-340 signature: x(R + T), then s. */
export const SIGNATURE_BYTES = 64
/** `oracle.info()` is free and returns the same values every time within one game. */
export const INFO_LIMIT = 8

/** Everything that is random in one game. */
export interface SwapInputs {
  readonly aliceKey: Uint8Array
  readonly bobKey: Uint8Array
  /** The secret Alice picks, before the lab gives T an even y. */
  readonly t: bigint
  readonly auxA: Uint8Array
  readonly auxB: Uint8Array
  /** Eight hex digits that make both messages new. */
  readonly swapNumber: string
}

/** One swap at the moment when Alice has published on ledger B and Bob has not claimed yet. */
export interface Swap {
  /** The secret behind T: t·G is the even-y point whose x-coordinate is Tx. */
  readonly t: bigint
  readonly Tx: XOnly
  /** Bob's pre-signature for ledger B, and the signature that Alice made from it. */
  readonly preB: PreSignature
  readonly signatureB: Uint8Array
  /** Alice's pre-signature for ledger A, which nobody has completed yet. */
  readonly preA: PreSignature
  readonly ledgerA: LedgerState
}

function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length))
}

export function randomInputs(): SwapInputs {
  return {
    aliceKey: schnorr.utils.randomSecretKey(),
    bobKey: schnorr.utils.randomSecretKey(),
    t: bytesToNum(schnorr.utils.randomSecretKey()),
    auxA: randomBytes(32),
    auxB: randomBytes(32),
    swapNumber: hex(randomBytes(4)),
  }
}

/** Run the honest swap of the Swap exhibit up to Alice's publication on ledger B. */
export function buildSwap(inputs: SwapInputs): Swap {
  const messageA = `Ledger A: 0.10 units, Alice to Bob, swap ${inputs.swapNumber}`
  const messageB = `Ledger B: 1500 units, Bob to Alice, swap ${inputs.swapNumber}`
  const text = new TextEncoder()
  const { t, Tx } = adaptorPoint(inputs.t)
  const preA = preSign(inputs.aliceKey, text.encode(messageA), Tx, { auxRand: inputs.auxA })
  const preB = preSign(inputs.bobKey, text.encode(messageB), Tx, { auxRand: inputs.auxB })
  const ledgerB = createLedger('B', normaliseSecret(inputs.bobKey).publicKey, '1500 units', messageB)
  const published = publishSpend(ledgerB, adapt(preB, t).signature, 'Alice', 3)
  const signatureB = published.ok ? readPublishedSignature(published.state) : null
  if (signatureB === null) throw new Error('Ledger B refused the completed signature, so this swap cannot be played.')
  return {
    t,
    Tx,
    preB,
    signatureB,
    preA,
    ledgerA: createLedger('A', normaliseSecret(inputs.aliceKey).publicKey, '0.10 units', messageA),
  }
}

// ---------------------------------------------------------------------------
// Exercise 1: extract the secret.
// ---------------------------------------------------------------------------

export interface SecretEvaluation {
  /** The 32 bytes are a number from 1 to n - 1. */
  readonly inRange: boolean
  /** The number times G is the point T itself, y-coordinate included. */
  readonly matchesT: boolean
  /** The number times G is -T: the same x as T and the other y. */
  readonly matchesMinusT: boolean
  readonly won: boolean
  readonly parity: SumParity
}

/** Judge one returned secret and state each win condition separately. */
export function evaluateSecret(answer: Uint8Array, swap: Swap): SecretEvaluation {
  const value = bytesToNum(answer)
  const T = liftX(swap.Tx)
  const inRange = value >= 1n && value < N
  const reduced = mod(value)
  const point = reduced === 0n ? null : mulG(reduced, 'the returned secret')
  const matchesT = point !== null && point.equals(T)
  const matchesMinusT = point !== null && point.equals(T.negate())
  return { inRange, matchesT, matchesMinusT, won: inRange && matchesT, parity: swap.preB.parity }
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainSecret(result: SecretEvaluation): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Secret extracted: t·G = T',
      detail: `On ledger B, R + T had an ${result.parity} y in this game. Your number times G is exactly the point T, so you hold the secret that Alice used to complete your pre-signature.`,
    }
  }
  if (!result.inRange) {
    return {
      title: 'This number cannot be the secret',
      detail: 'The secret t is a whole number from 1 to n − 1, where n is the order of the group. Your 32 bytes hold 0, or a number that is not below n. Take your result modulo n before you turn it into bytes.',
    }
  }
  if (result.matchesMinusT) {
    return {
      title: 'Right number, wrong sign',
      detail: `You returned n − t. Your number times G is −T: it has the same x as T, but its y is odd. On ledger B, R + T had an ${result.parity} y in this game. Find out what that does to t inside the completed signature.`,
    }
  }
  return {
    title: 'Not the secret behind T',
    detail: 'Your number times G is not the point T. Compare the published signature with the pre-signature that it was made from.',
  }
}

// ---------------------------------------------------------------------------
// Exercise 2: complete the other pre-signature.
// ---------------------------------------------------------------------------

export interface CompletionEvaluation {
  /** Ledger A took the signature: the library's BIP-340 verify accepts it. */
  readonly accepted: boolean
  readonly won: boolean
  /** The ledger's own words when it refused. */
  readonly reason: string
  /** What the answer was, when the lab can name it. */
  readonly alreadyOnLedgerB: boolean
  readonly stillPreSignature: boolean
  readonly otherNonce: boolean
  readonly wrongSign: boolean
  readonly parityA: SumParity
  readonly parityB: SumParity
}

/** Offer one returned signature to ledger A. Its verdict alone decides the game. */
export function evaluateCompletion(answer: Uint8Array, swap: Swap): CompletionEvaluation {
  const { preA, preB, t } = swap
  const spend = publishSpend(swap.ledgerA, answer, 'Bob', 4)
  const wrongSign = adapt({ ...preA, parity: preA.parity === 'even' ? 'odd' : 'even' }, t).signature
  return {
    accepted: spend.ok,
    won: spend.ok,
    reason: spend.ok ? '' : spend.reason,
    alreadyOnLedgerB: eqBytes(answer, swap.signatureB),
    stillPreSignature: eqBytes(answer, preSignatureAsBytes(preA)),
    otherNonce: !eqBytes(answer.slice(0, 32), preA.sumX),
    wrongSign: eqBytes(answer, wrongSign),
    parityA: preA.parity,
    parityB: preB.parity,
  }
}

/** Say what happened in plain words, naming the clearest reason for a refusal. */
export function explainCompletion(result: CompletionEvaluation): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Ledger A accepted your signature',
      detail: `The library’s BIP-340 verify accepts it under Alice’s key. R + T had an ${result.parityB} y on ledger B and an ${result.parityA} y on ledger A in this game.`,
    }
  }
  if (result.alreadyOnLedgerB) {
    return {
      title: 'This signature is already on ledger B',
      detail: 'It was made with your own key for the message of ledger B. Ledger A needs a signature under Alice’s key: complete her pre-signature with t.',
    }
  }
  if (result.stillPreSignature) {
    return {
      title: 'This is still the pre-signature',
      detail: 'You returned x(R + T) and ŝ as Alice sent them. The verifier refuses a pre-signature until the secret t is put into it.',
    }
  }
  if (result.otherNonce) {
    return {
      title: 'The first 32 bytes are not x(R + T)',
      detail: 'A signature is x(R + T) followed by s. Take x(R + T) from Alice’s pre-signature for ledger A.',
    }
  }
  if (result.wrongSign) {
    return {
      title: 'Right secret, wrong sign',
      detail: `Your s differs from the right one only in the sign of t. R + T had an ${result.parityB} y on ledger B and an ${result.parityA} y on ledger A in this game. Each pre-signature has its own R, so check the sign in both steps.`,
    }
  }
  return {
    title: 'Ledger A refused this signature',
    detail: 'The library’s BIP-340 verify does not accept it under Alice’s key. The first 32 bytes are right. The last 32 bytes are not the s that you get when you put the secret t into ŝ.',
  }
}

// ---------------------------------------------------------------------------
// The game.
// ---------------------------------------------------------------------------

const NAMES: Readonly<Record<AdaptorExercise, { readonly what: string; readonly bytes: number; readonly how: string }>> = {
  'extract-secret': {
    what: 'the secret t',
    bytes: SECRET_BYTES,
    how: 'return t.to_bytes(32, "big")',
  },
  'complete-signature': {
    what: 'the completed signature',
    bytes: SIGNATURE_BYTES,
    how: 'return sum_x + s.to_bytes(32, "big")',
  },
}

/** Read the answer strictly. Every refusal here ends the game as an error, never as a loss. */
export function readAnswer(raw: unknown, exercise: AdaptorExercise): Uint8Array {
  const { what, bytes, how } = NAMES[exercise]
  if (!(raw instanceof Uint8Array)) {
    throw new Error(`recover(oracle) must return ${what} as one bytes value of ${bytes} bytes. End your function with, for example: ${how}`)
  }
  if (raw.length !== bytes) {
    throw new Error(`Wrong length: ${what} must be exactly ${bytes} bytes, but you returned ${raw.length}.`)
  }
  return raw
}

function publicPreSignature(pre: PreSignature): { readonly [key: string]: WireValue } {
  return { R: pre.rx.slice(), sum_x: pre.sumX.slice(), parity: pre.parity, s_hat: numTo32(pre.sHat) }
}

/** What `oracle.info()` discloses: what Bob knows at this moment, and nothing else. */
export function publicValues(swap: Swap, exercise: AdaptorExercise): WireValue {
  const ledgerB = { pre_signature: publicPreSignature(swap.preB), signature: swap.signatureB.slice() }
  if (exercise === 'extract-secret') return { T: swap.Tx.slice(), ledger_b: ledgerB }
  const { lockedTo, spendMessage } = swap.ledgerA.output
  return {
    T: swap.Tx.slice(),
    ledger_b: ledgerB,
    ledger_a: { pre_signature: publicPreSignature(swap.preA), public_key: lockedTo.slice(), message: spendMessage },
  }
}

export interface AdaptorGameOptions {
  /** A fixed swap for tests. Real games always make a new one. */
  readonly swap?: Swap
}

/** One fresh game for the browser Challenge. */
export function createAdaptorChallenge(
  exercise: AdaptorExercise,
  options: AdaptorGameOptions = {},
): StudentGame<Uint8Array> {
  const swap = options.swap ?? buildSwap(randomInputs())
  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0)
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.')
          return publicValues(swap, exercise)
        },
      },
    },
    parseResult: (raw) => readAnswer(raw, exercise),
    judge(answer): KitJudgement {
      const shared = {
        exercise,
        T: hex(swap.Tx),
        secret: hex(numTo32(swap.t)),
        returned: hex(answer),
        ledger_b_parity: swap.preB.parity,
      }
      if (exercise === 'extract-secret') {
        const result = evaluateSecret(answer, swap)
        return {
          won: result.won,
          ...explainSecret(result),
          record: { ...shared, in_range: result.inRange, times_g_is_T: result.matchesT, times_g_is_minus_T: result.matchesMinusT },
        }
      }
      const result = evaluateCompletion(answer, swap)
      return {
        won: result.won,
        ...explainCompletion(result),
        record: {
          ...shared,
          ledger_a_parity: swap.preA.parity,
          ledger_a: result.accepted ? 'accept' : 'reject',
          ledger_a_reason: result.accepted ? null : result.reason,
        },
      }
    },
  })
}
