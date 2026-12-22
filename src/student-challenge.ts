import 'crypto-lab-hidden-bit/experiments/style.css'
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments'

import completeSolution from '../python/solutions/complete_signature.py?raw'
import extractSolution from '../python/solutions/extract_secret.py?raw'
import completeStarter from '../python/starters/complete_signature.py?raw'
import extractStarter from '../python/starters/extract_secret.py?raw'
import {
  INFO_LIMIT,
  SECRET_BYTES,
  SIGNATURE_BYTES,
  createAdaptorChallenge,
} from './challenge/adaptor-secret'

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(32); }'

const PRE_SIGNATURE = 'A "pre_signature" is a dictionary with "R", "sum_x" and "s_hat" (32 bytes each) and "parity" ("even" or "odd"). "s_hat" is the number ŝ, "sum_x" is x(R + T), the x-coordinate of R + T, and "parity" describes its y-coordinate.'

const EXTRACT_API = `def recover(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "T" (32 bytes) and "ledger_b". info["ledger_b"] holds your "pre_signature" and the "signature" that Alice published (64 bytes: x(R + T), then s). ${PRE_SIGNATURE}`

const COMPLETE_API = `def recover(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns "T" and "ledger_b" as in the first exercise, and also "ledger_a". info["ledger_a"] holds Alice’s "pre_signature", her "public_key" (32 bytes) and the "message" (text). ${PRE_SIGNATURE}`

/** The shared quick reference lists the return shapes of other labs. Both exercises here return one bytes value. */
const QUICK_REFERENCE = `Return shape in this lab: <code>recover</code> returns one bytes value. In the first exercise it is t: <code>return t.to_bytes(32, "big")</code>. In the second it is the signature: <code>return sum_x + s.to_bytes(32, "big")</code>.`

const READING = [
  {
    href: 'https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki',
    label: 'BIP 340, Schnorr Signatures for secp256k1: the section “Adaptor Signatures” describes the offset by t, and “Verification” gives the rule for the even y',
  },
  {
    href: 'https://doi.org/10.1007/978-3-030-92075-3_22',
    label: 'Aumayr et al. (2021), Generalized Channels from Limited Blockchain Scripts and Adaptor Signatures: the first formal definition of adaptor signatures as a tool of their own',
  },
]

const FRESH = 'Every game makes new keys, a new t, new nonces and new messages.'

export const extractSecret: StudentExercise<Uint8Array> = {
  id: 'adaptor-extract-secret',
  label: 'Extract the secret from ledger B',
  description:
    'You are Bob. You gave Alice a pre-signature. She completed it with her secret t and published the completed signature. Compare the two and return t.',
  inputHint:
    `Return t as exactly ${SECRET_BYTES} bytes, most significant byte first. In Python: t.to_bytes(${SECRET_BYTES}, "big"). Take t modulo n first, so that it is never negative.`,
  apiHint: EXTRACT_API,
  metric: {
    kind: 'recovery',
    explanation: 'Recovery success is the share of fresh games in which your program returned Alice’s secret: a number t from 1 to n − 1 for which t·G is exactly the point T. A right number with the wrong sign does not count. The result is about pre-signatures made by this lab. Giving t to the holder of the pre-signature is what an adaptor signature is for, so a high rate does not mean that something is broken.',
  },
  card: {
    construction:
      'Real BIP-340 signatures on the curve secp256k1, with this lab’s own adaptor layer. R is the signer’s nonce point: a point that is made new for each signature. T = t·G is the point of the secret t, where G is a fixed point of the curve. A completed signature holds the number s, which fits the point R + T. A pre-signature holds the number ŝ, which fits R without T, so the verifier refuses it. In Python, ŝ is called s_hat. All numbers are taken modulo n, the order of the group.',
    game:
      'You receive T, your own pre-signature for ledger B, and the completed signature that Alice published there. You return t. The game multiplies your number by G and compares the result with T.',
    budget: `Calling oracle.info() is free, up to ${INFO_LIMIT} times per game. You get one answer per game.`,
    predict:
      'Suppose a program always returns s − ŝ modulo n, the plain difference of the two numbers. How often does it win: never, in about half of the games, or always? Decide before you run anything.',
    notes: [
      'BIP-340 stores only the x-coordinate of a point. Two points share each x, one with an even y and one with an odd y, and BIP-340 always means the one with the even y.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: extractStarter, apiHint: EXTRACT_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: extractSolution,
    title: 'Subtract, then follow the sign',
    prediction: 'Every fresh game is won: 100% success. Without the two lines for the odd case, the program wins about half of the games.',
    explanation:
      'The number ŝ is k + e·d: the signer’s nonce k, and the signer’s secret key d times the challenge e, a hash value that the verifier computes too. The number s contains the same k + e·d, so this part disappears when you subtract. Only t is left. Its sign depends on the point R + T. When R + T has an even y, Alice computed s = ŝ + t. When it has an odd y, the verifier uses the negative point −(R + T), so she had to compute s = ŝ − t. The nonce is new in every game, so each case comes up in about half of the games. A program that always returns s − ŝ is right in the even games only. In the other games it returns n − t, whose point −T has the same x as T. Nothing is broken here, and there is no fixed version: the pre-signature is made so that its holder learns t from the published signature. Somebody who sees only the published signature does not get t, because the pre-signature is missing.',
  },
  createGame: () => createAdaptorChallenge('extract-secret'),
}

export const completeSignature: StudentExercise<Uint8Array> = {
  id: 'adaptor-complete-signature',
  label: 'Complete the signature for ledger A',
  description:
    'You are still Bob. Alice’s pre-signature for ledger A needs the same secret t. Use t to complete it, so that ledger A accepts the signature and pays you Alice’s coins.',
  inputHint:
    `Return the completed signature as exactly ${SIGNATURE_BYTES} bytes: x(R + T) from Alice’s pre-signature, then s as 32 bytes, most significant byte first.`,
  apiHint: COMPLETE_API,
  metric: {
    kind: 'recovery',
    explanation: 'Recovery success is the share of fresh games in which ledger A accepted your signature. Ledger A is a model with one real rule: the signature library’s own BIP-340 verification must accept your 64 bytes under Alice’s public key and the message of ledger A. The result is about pre-signatures made by this lab. Completing Alice’s pre-signature with t is the last step of an honest swap and not a forgery.',
  },
  card: {
    construction:
      'Two pre-signatures that need the same secret t: yours for ledger B and Alice’s for ledger A. Each signer made a new nonce point R, so each ledger has its own point R + T.',
    game:
      'You receive T, both pre-signatures, the signature that Alice published on ledger B, and Alice’s public key and message for ledger A. You return a signature for ledger A.',
    budget: `Calling oracle.info() is free, up to ${INFO_LIMIT} times per game. You get one answer per game.`,
    predict:
      'Suppose a program ignores the parity in both steps: it always uses t = s − ŝ, and then s = ŝ + t. How often does ledger A accept its answer, and why? Decide before you run anything.',
    notes: [
      'You do not need Alice’s secret key. She has already done her part of the signature inside the pre-signature.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: completeStarter, apiHint: COMPLETE_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: completeSolution,
    title: 'Read t on ledger B, use it on ledger A',
    prediction: 'Every fresh game is won: 100% success. A program that ignores the parity in both steps wins about half of the games.',
    explanation:
      'The first step is the first exercise: t comes from ledger B, with the sign of ledger B. The second step puts t into Alice’s pre-signature. Her R is a different point, so R + T on ledger A has its own parity and t gets its own sign. The result is an ordinary BIP-340 signature by Alice, and the library accepts it. Without this step ledger A refuses the bytes, because t is still missing in ŝ. A program that ignores both parities makes the same mistake twice when both points R + T have an odd y, and the two mistakes cancel. It loses when the parities are different, which happens in about half of the games. Nothing is broken here: this is how Bob gets paid in an honest swap. The risk in a real swap lies elsewhere: Bob must check that Alice’s pre-signature was really made for T before he goes on with the swap. The Swap tab shows what happens when he does not.',
  },
  createGame: () => createAdaptorChallenge('complete-signature'),
}

export function mountAdaptorGateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace')
  return mountStudentWorkspace(panel, {
    exercises: [extractSecret, completeSignature],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Compare your pre-signature with the published signature to find a secret, then use the secret to complete another pre-signature.',
    intro:
      'The Relation and Swap tabs run these steps for you. Here you write them yourself in Python and measure how often your program is right. A pre-signature is a signature that is not valid yet, because a secret number t is still missing. This is not an attack on a broken scheme: adaptor signatures are made so that the holder of the pre-signature learns t when the completed signature is published.',
    rules:
      `${FRESH} In the first exercise you win a game when your number t is from 1 to n − 1 and t·G is exactly the point T. In the second exercise you win when ledger A accepts your signature: it must pass the signature library’s own BIP-340 verification with Alice’s public key and the message of ledger A. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new swap. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what oracle.info() gave your program and the verdict on your answer. When the sign of t was wrong, the verdict says so and names the parity of R + T in that game.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think a program wins that always returns s − ŝ.',
        'Run the starter of the first exercise without changing it. Explain why s alone is not the secret.',
        'Write the program that always returns s − ŝ, play 20 games and compare the result with your prediction.',
        'Add the case that is missing, so that every game is won. Then solve the second exercise.',
        'In the second exercise, ignore the parity in both steps and play 20 games. Explain why two wrong signs can still give a valid signature.',
      ],
      handIn: 'Hand in your two programs, the exported results and two sentences that answer the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'adaptor-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'adaptor-gate-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').startsWith('Return shapes:')) item.innerHTML = QUICK_REFERENCE
      }
    },
  })
}
