// MODELED two-party payment channel, Poon–Dryja style, at toy scale.
//
// What is REAL here: every signature is a BIP-340 Schnorr signature made and checked by
// the library's unmodified sign/verify; every per-commitment secret comes from BOLT #3's
// generate_from_seed; every revocation key, delayed key and revocation private key comes
// from BOLT #3's derivations (checked against Appendix D and E in bolt3.test.ts); and the
// receiver stores revealed secrets in BOLT #3's compact store with its double-check.
//
// What is MODELED: transactions are data structures with this lab's own serialization,
// not Bitcoin transactions -- no txid, no sighash, no script interpreter, no mempool, no
// fees, no dust, no HTLCs, no anchors. The 2-of-2 funding output is modeled as "both
// parties' BIP-340 signatures over the commitment's digest", not a MuSig2 aggregate key
// (real taproot channels aggregate; BOLT #3 itself uses ECDSA with OP_CHECKMULTISIG).
// The to_local output's two spend paths are modeled as a rule the chain model enforces:
// a signature under revocationpubkey at any height, or a signature under
// local_delayedpubkey once the height counter reaches confirmation + to_self_delay.
// Heights are a counter. Whichever valid spend reaches the chain model first wins.
//
// This file does NOT import ./adaptor.ts. Poon–Dryja revocation needs no adaptor
// signatures; the generalized-channel construction that does is named as this
// exhibit's extension seam on the page, not faked here.

import { schnorr } from '@noble/curves/secp256k1.js'
import {
  N,
  mod,
  mulG,
  bytesToNum,
  numTo32,
  taggedHash,
  compressed,
  hex,
  normaliseSecret,
  CryptoInputError,
  type Pt,
} from './secp'
import {
  generateFromSeed,
  indexForCommitment,
  perCommitmentPoint,
  derivePubkey,
  derivePrivkey,
  revocationPubkey,
  revocationPrivkey,
  ShachainStore,
} from './bolt3'

export type PartyName = 'Alice' | 'Bob'
export type CloseScenario = 'honest' | 'watched' | 'offline'

export const CAPACITY = 100_000
/** Blocks the holder of a commitment must wait for its own to_local. 144 is about a day. */
export const TO_SELF_DELAY = 144
export const OPEN_HEIGHT = 800
/** The agreed states. Alice pays Bob twice; state 0 is the one she would like back. */
export const BALANCES: readonly { Alice: number; Bob: number }[] = [
  { Alice: 70_000, Bob: 30_000 },
  { Alice: 40_000, Bob: 60_000 },
  { Alice: 20_000, Bob: 80_000 },
]

const text = new TextEncoder()
const other = (p: PartyName): PartyName => (p === 'Alice' ? 'Bob' : 'Alice')

/** Deterministic toy secrets, so two readers of the same link see the same run. */
function toySecret(label: string): bigint {
  const k = mod(bytesToNum(taggedHash('AdaptorGate/channel-key', text.encode(label))))
  if (k === 0n) throw new CryptoInputError('toy secret derived to 0')
  return k
}

export interface Party {
  name: PartyName
  /** Signs every commitment (the modeled 2-of-2). */
  fundingSecret: Uint8Array
  fundingPubkey: Uint8Array
  revocationBasepointSecret: bigint
  revocationBasepoint: Pt
  delayedBasepointSecret: bigint
  delayedBasepoint: Pt
  /** remotepubkey is simply this basepoint (BOLT #3, remotepubkey Derivation). */
  paymentBasepointSecret: bigint
  paymentBasepoint: Pt
  /** The per-connection seed per-commitment secrets come from. Never revealed. */
  shachainSeed: Uint8Array
}

export function makeParty(name: PartyName): Party {
  const fundingSecret = numTo32(toySecret(`${name}/funding`))
  const r = toySecret(`${name}/revocation-basepoint`)
  const d = toySecret(`${name}/delayed-payment-basepoint`)
  const p = toySecret(`${name}/payment-basepoint`)
  return {
    name,
    fundingSecret,
    fundingPubkey: normaliseSecret(fundingSecret).publicKey,
    revocationBasepointSecret: r,
    revocationBasepoint: mulG(r),
    delayedBasepointSecret: d,
    delayedBasepoint: mulG(d),
    paymentBasepointSecret: p,
    paymentBasepoint: mulG(p),
    shachainSeed: taggedHash('AdaptorGate/shachain-seed', text.encode(name)),
  }
}

export function perCommitmentSecretOf(party: Party, n: number): Uint8Array {
  return generateFromSeed(party.shachainSeed, indexForCommitment(n))
}

export interface ToLocal {
  amount: number
  /** Spendable at once by whoever knows revocationprivkey. */
  revocationPubkey: Uint8Array
  /** Spendable by the holder once to_self_delay blocks have passed. */
  delayedPubkey: Uint8Array
  toSelfDelay: number
}

export interface ToRemote {
  amount: number
  /** The counterparty's payment basepoint, spendable at once. */
  key: Uint8Array
}

export interface Commitment {
  channelId: Uint8Array
  /** Whose commitment this is: only the holder can broadcast it. */
  holder: PartyName
  stateNumber: number
  perCommitmentPoint: Uint8Array
  toLocal: ToLocal
  toRemote: ToRemote
  /** taggedHash over this lab's serialization of every field above. */
  digest: Uint8Array
  /** Both parties' BIP-340 signatures over the digest: the modeled 2-of-2. */
  sigs: Record<PartyName, Uint8Array>
}

export function channelIdOf(a: Party, b: Party): Uint8Array {
  const cap = new Uint8Array(8)
  new DataView(cap.buffer).setBigUint64(0, BigInt(CAPACITY))
  return taggedHash('AdaptorGate/funding', a.fundingPubkey, b.fundingPubkey, cap)
}

function u64(n: number): Uint8Array {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, BigInt(n))
  return b
}

/** This lab's serialization -- not a Bitcoin transaction and not a sighash. */
export function commitmentDigest(c: Omit<Commitment, 'digest' | 'sigs'>): Uint8Array {
  return taggedHash(
    'AdaptorGate/commitment',
    c.channelId,
    text.encode(c.holder),
    u64(c.stateNumber),
    c.perCommitmentPoint,
    u64(c.toLocal.amount),
    c.toLocal.revocationPubkey,
    c.toLocal.delayedPubkey,
    u64(c.toLocal.toSelfDelay),
    u64(c.toRemote.amount),
    c.toRemote.key,
  )
}

/**
 * Build `holder`'s commitment for state n. The revocation key mixes the COUNTERPARTY's
 * revocation basepoint with the HOLDER's per-commitment point, so the counterparty can
 * compute its private key only after the holder reveals that state's secret.
 */
export function buildCommitment(
  channelId: Uint8Array,
  holder: Party,
  counterparty: Party,
  n: number,
): Commitment {
  const bal = BALANCES[n]
  if (!bal) throw new CryptoInputError(`no state ${n}`)
  const pcp = perCommitmentPoint(perCommitmentSecretOf(holder, n))
  const body = {
    channelId,
    holder: holder.name,
    stateNumber: n,
    perCommitmentPoint: compressed(pcp),
    toLocal: {
      amount: bal[holder.name],
      revocationPubkey: compressed(revocationPubkey(counterparty.revocationBasepoint, pcp)),
      delayedPubkey: compressed(derivePubkey(holder.delayedBasepoint, pcp)),
      toSelfDelay: TO_SELF_DELAY,
    },
    toRemote: { amount: bal[counterparty.name], key: compressed(counterparty.paymentBasepoint) },
  }
  const digest = commitmentDigest(body)
  const aux = new Uint8Array(32)
  const sigs = {
    [holder.name]: schnorr.sign(digest, holder.fundingSecret, aux),
    [counterparty.name]: schnorr.sign(digest, counterparty.fundingSecret, aux),
  } as Record<PartyName, Uint8Array>
  return { ...body, digest, sigs }
}

// ---------------------------------------------------------------------------
// Revocation: at n -> n+1 each side hands over its state-n per-commitment secret.
// ---------------------------------------------------------------------------

export interface Revocation {
  stateNumber: number
  revealedBy: PartyName
  receivedBy: PartyName
  secret: Uint8Array
  /** secret * G equals the per-commitment point the revealer committed to for state n. */
  matchesPoint: boolean
  /** BOLT #3's compact store accepted it (its double-check against older secrets). */
  stored: boolean
  reason: string
}

/**
 * The receiver checks a revealed secret against the point it already holds for that
 * state and stores it. Fail-closed: a secret that does not match is not stored, and
 * a store that refuses it is reported rather than ignored.
 */
export function receiveRevocation(
  store: ShachainStore,
  expectedPoint: Uint8Array,
  secret: Uint8Array,
  n: number,
  revealedBy: PartyName,
): Revocation {
  const base = { stateNumber: n, revealedBy, receivedBy: other(revealedBy), secret }
  let point: Uint8Array
  try {
    point = compressed(perCommitmentPoint(secret))
  } catch (err) {
    return { ...base, matchesPoint: false, stored: false, reason: (err as Error).message }
  }
  if (hex(point) !== hex(expectedPoint)) {
    return { ...base, matchesPoint: false, stored: false, reason: 'secret * G is not the per-commitment point for this state' }
  }
  const ins = store.insert(secret, indexForCommitment(n))
  if (!ins.ok) return { ...base, matchesPoint: true, stored: false, reason: ins.reason }
  return { ...base, matchesPoint: true, stored: true, reason: 'checked against its point and stored' }
}

// ---------------------------------------------------------------------------
// The chain model.
// ---------------------------------------------------------------------------

export interface BroadcastCheck {
  id: 'funding-unspent' | 'digest' | 'sig-Alice' | 'sig-Bob' | 'capacity' | 'delay'
  label: string
  ok: boolean
}

export type SpendPath = 'revocation' | 'delayed' | 'to_remote'

export interface OutputSpend {
  path: SpendPath
  by: PartyName
  height: number
  signature: Uint8Array
}

export interface Chain {
  height: number
  fundingPubkeys: Record<PartyName, Uint8Array>
  confirmed: { commitment: Commitment; height: number } | null
  toLocalSpent: OutputSpend | null
  toRemoteSpent: OutputSpend | null
}

export function newChain(a: Party, b: Party): Chain {
  return {
    height: OPEN_HEIGHT,
    fundingPubkeys: { Alice: a.fundingPubkey, Bob: b.fundingPubkey },
    confirmed: null,
    toLocalSpent: null,
    toRemoteSpent: null,
  }
}

function verify(sig: Uint8Array, msg: Uint8Array, xonly: Uint8Array): boolean {
  try {
    return schnorr.verify(sig, msg, xonly)
  } catch {
    return false
  }
}

/** The x-only key BIP-340 verifies under, taken from a 33-byte compressed key. */
export const xOnlyOf = (key33: Uint8Array): Uint8Array => key33.slice(1)

/**
 * Everything the chain model checks before it confirms a commitment. It has no idea
 * which state is current -- nothing on a chain does -- so a revoked commitment with
 * both signatures passes every one of these.
 */
export function broadcastChecks(chain: Chain, c: Commitment): BroadcastCheck[] {
  const { digest: _d, sigs: _s, ...body } = c
  return [
    { id: 'funding-unspent', label: 'it spends the funding output, which is still unspent', ok: chain.confirmed === null },
    { id: 'digest', label: 'its digest recomputes from its own fields', ok: hex(commitmentDigest(body)) === hex(c.digest) },
    { id: 'sig-Alice', label: "Alice's funding signature verifies (BIP-340)", ok: verify(c.sigs.Alice, c.digest, chain.fundingPubkeys.Alice) },
    { id: 'sig-Bob', label: "Bob's funding signature verifies (BIP-340)", ok: verify(c.sigs.Bob, c.digest, chain.fundingPubkeys.Bob) },
    { id: 'capacity', label: 'its outputs add up to the channel capacity', ok: c.toLocal.amount + c.toRemote.amount === CAPACITY },
    { id: 'delay', label: 'its to_local output carries the agreed to_self_delay', ok: c.toLocal.toSelfDelay === TO_SELF_DELAY },
  ]
}

export type ChainResult = { ok: true; chain: Chain } | { ok: false; reason: string }

export function broadcast(chain: Chain, c: Commitment): ChainResult & { checks: BroadcastCheck[] } {
  const checks = broadcastChecks(chain, c)
  const failed = checks.find((k) => !k.ok)
  if (failed) return { ok: false, reason: `refused: ${failed.label} -- false`, checks }
  return { ok: true, chain: { ...chain, confirmed: { commitment: c, height: chain.height } }, checks }
}

export function advance(chain: Chain, blocks: number): Chain {
  return { ...chain, height: chain.height + blocks }
}

/** What a sweep signs: this lab's digest of the output being spent, its path and recipient. */
export function sweepMessage(c: Commitment, path: SpendPath, to: PartyName): Uint8Array {
  return taggedHash('AdaptorGate/sweep', c.digest, text.encode(path), text.encode(to))
}

/** Sign a sweep with a raw scalar, the way BIP-340 signs with any secret key. */
export function signSweep(secret: bigint, c: Commitment, path: SpendPath, to: PartyName): Uint8Array {
  return schnorr.sign(sweepMessage(c, path, to), numTo32(secret), new Uint8Array(32))
}

/**
 * Spend the confirmed commitment's to_local output. The revocation path needs a
 * signature under revocationpubkey and no wait; the delayed path needs a signature
 * under local_delayedpubkey and height >= confirmation + to_self_delay. An output is
 * spent once: a second valid spend is refused, however valid it is.
 */
export function spendToLocal(chain: Chain, path: 'revocation' | 'delayed', by: PartyName, sig: Uint8Array): ChainResult {
  const conf = chain.confirmed
  if (!conf) return { ok: false, reason: 'no commitment is confirmed' }
  if (chain.toLocalSpent) {
    return { ok: false, reason: `to_local was already spent by ${chain.toLocalSpent.by} at height ${chain.toLocalSpent.height} (${chain.toLocalSpent.path} path)` }
  }
  const c = conf.commitment
  if (path === 'delayed') {
    const opens = conf.height + c.toLocal.toSelfDelay
    if (chain.height < opens) {
      return { ok: false, reason: `timelock: height ${chain.height} is before ${opens} (confirmed at ${conf.height} + to_self_delay ${c.toLocal.toSelfDelay})` }
    }
  }
  const key = path === 'revocation' ? c.toLocal.revocationPubkey : c.toLocal.delayedPubkey
  if (!verify(sig, sweepMessage(c, path, by), xOnlyOf(key))) {
    return { ok: false, reason: `not a valid BIP-340 signature under the ${path === 'revocation' ? 'revocation' : 'delayed'} key` }
  }
  return { ok: true, chain: { ...chain, toLocalSpent: { path, by, height: chain.height, signature: sig } } }
}

export function spendToRemote(chain: Chain, by: PartyName, sig: Uint8Array): ChainResult {
  const conf = chain.confirmed
  if (!conf) return { ok: false, reason: 'no commitment is confirmed' }
  if (chain.toRemoteSpent) return { ok: false, reason: 'to_remote was already spent' }
  const c = conf.commitment
  if (!verify(sig, sweepMessage(c, 'to_remote', by), xOnlyOf(c.toRemote.key))) {
    return { ok: false, reason: 'not a valid BIP-340 signature under the to_remote key' }
  }
  return { ok: true, chain: { ...chain, toRemoteSpent: { path: 'to_remote', by, height: chain.height, signature: sig } } }
}

/** Who holds what on the chain model, summed over the spent outputs. */
export function settled(chain: Chain): Record<PartyName, number> {
  const out: Record<PartyName, number> = { Alice: 0, Bob: 0 }
  const c = chain.confirmed?.commitment
  if (!c) return out
  if (chain.toLocalSpent) out[chain.toLocalSpent.by] += c.toLocal.amount
  if (chain.toRemoteSpent) out[chain.toRemoteSpent.by] += c.toRemote.amount
  return out
}

// ---------------------------------------------------------------------------
// The penalty: derive the revocation key from what was revealed.
// ---------------------------------------------------------------------------

export type PenaltyKey =
  | { ok: true; secret: bigint; perCommitmentSecret: Uint8Array; matchesOutput: true }
  | { ok: false; reason: string }

/**
 * The victim's side: look up the per-commitment secret for the broadcast state in the
 * store of revealed secrets, derive revocationprivkey, and confirm it really is the key
 * on the output before signing anything. For the CURRENT state no secret was ever
 * revealed, so there is nothing to derive from -- the honest close is unpunishable.
 */
export function derivePenaltyKey(victim: Party, store: ShachainStore, c: Commitment): PenaltyKey {
  const pcs = store.lookup(indexForCommitment(c.stateNumber))
  if (!pcs) {
    return { ok: false, reason: `no revocation secret for state ${c.stateNumber} was ever revealed: it was not revoked` }
  }
  const secret = revocationPrivkey(victim.revocationBasepointSecret, pcs)
  if (hex(compressed(mulG(secret))) !== hex(c.toLocal.revocationPubkey)) {
    return { ok: false, reason: 'the derived key is not the revocation key on this output' }
  }
  return { ok: true, secret, perCommitmentSecret: pcs, matchesOutput: true }
}

// ---------------------------------------------------------------------------
// The run the exhibit steps through.
// ---------------------------------------------------------------------------

export interface ChannelStep {
  n: number
  height: number | null
  title: string
  detail: string
  status: 'ok' | 'blocked' | 'warn'
}

export interface ChannelRun {
  scenario: CloseScenario
  alice: Party
  bob: Party
  channelId: Uint8Array
  commitments: Record<PartyName, Commitment>[]
  revocations: Revocation[]
  /** Alice's commitment that reaches the chain, and whether it was revoked. */
  broadcastState: number
  broadcastChecks: BroadcastCheck[]
  broadcastAccepted: boolean
  broadcastHeight: number
  penalty: {
    attempted: boolean
    key: PenaltyKey
    atHeight: number | null
    landed: boolean
    reason: string
    signature: Uint8Array | null
  }
  delayed: {
    earlyAttempt: { height: number; landed: boolean; reason: string } | null
    atHeight: number | null
    landed: boolean
    reason: string
  }
  final: Record<PartyName, number>
  /** The last state both parties signed and neither revoked. */
  agreed: Record<PartyName, number>
  steps: ChannelStep[]
}

export function runChannel(scenario: CloseScenario): ChannelRun {
  const alice = makeParty('Alice')
  const bob = makeParty('Bob')
  const channelId = channelIdOf(alice, bob)
  const steps: ChannelStep[] = []
  const push = (height: number | null, title: string, detail: string, status: ChannelStep['status'] = 'ok') =>
    steps.push({ n: steps.length + 1, height, title, detail, status })

  push(null, 'Fund the channel', `Alice and Bob lock ${CAPACITY.toLocaleString('en-US')} sat into one output that needs both of their signatures.`)

  // Each side keeps a store of the secrets the OTHER side revealed.
  const stores: Record<PartyName, ShachainStore> = { Alice: new ShachainStore(), Bob: new ShachainStore() }
  const commitments: Record<PartyName, Commitment>[] = []
  const revocations: Revocation[] = []
  for (let n = 0; n < BALANCES.length; n++) {
    commitments.push({
      Alice: buildCommitment(channelId, alice, bob, n),
      Bob: buildCommitment(channelId, bob, alice, n),
    })
    push(
      null,
      `Sign state ${n}`,
      `Alice ${BALANCES[n].Alice.toLocaleString('en-US')} / Bob ${BALANCES[n].Bob.toLocaleString('en-US')}. Each side holds its own commitment, signed by both.`,
    )
    if (n > 0) {
      for (const who of [alice, bob]) {
        const prev = commitments[n - 1][who.name]
        const r = receiveRevocation(stores[other(who.name)], prev.perCommitmentPoint, perCommitmentSecretOf(who, n - 1), n - 1, who.name)
        revocations.push(r)
        push(
          null,
          `${who.name} revokes state ${n - 1}`,
          `${who.name} hands ${r.receivedBy} the per-commitment secret for state ${n - 1}; ${r.receivedBy} ${r.stored ? 'checks it against its point and stores it' : `refuses it: ${r.reason}`}.`,
          r.stored ? 'ok' : 'blocked',
        )
      }
    }
  }

  const latest = BALANCES.length - 1
  const broadcastState = scenario === 'honest' ? latest : 0
  const c = commitments[broadcastState].Alice
  let chain = newChain(alice, bob)
  const b = broadcast(chain, c)
  const broadcastHeight = chain.height
  if (b.ok) chain = b.chain
  push(
    broadcastHeight,
    scenario === 'honest' ? `Alice closes with state ${latest}` : 'Alice broadcasts revoked state 0',
    b.ok
      ? `Every check the chain runs passes, and it confirms at height ${broadcastHeight}. To Alice ${c.toLocal.amount.toLocaleString('en-US')} (delayed), to Bob ${c.toRemote.amount.toLocaleString('en-US')}.`
      : b.reason,
    scenario === 'honest' ? 'ok' : 'warn',
  )

  // Bob's to_remote output is his at once, whichever state was broadcast.
  const remote = spendToRemote(chain, 'Bob', signSweep(bob.paymentBasepointSecret, c, 'to_remote', 'Bob'))
  if (remote.ok) chain = remote.chain

  const bobStore = stores.Bob
  const key = derivePenaltyKey(bob, bobStore, c)
  const penalty: ChannelRun['penalty'] = { attempted: false, key, atHeight: null, landed: false, reason: '', signature: null }
  const delayed: ChannelRun['delayed'] = { earlyAttempt: null, atHeight: null, landed: false, reason: '' }
  const aliceDelayedSecret = derivePrivkey(alice.delayedBasepointSecret, perCommitmentPoint(perCommitmentSecretOf(alice, broadcastState)))
  const aliceSweep = () => signSweep(aliceDelayedSecret, c, 'delayed', 'Alice')

  const tryPenalty = () => {
    penalty.attempted = true
    penalty.atHeight = chain.height
    if (!key.ok) {
      penalty.reason = key.reason
      return
    }
    const sig = signSweep(key.secret, c, 'revocation', 'Bob')
    penalty.signature = sig
    const r = spendToLocal(chain, 'revocation', 'Bob', sig)
    penalty.landed = r.ok
    penalty.reason = r.ok ? 'the chain accepted a signature under revocationpubkey' : r.reason
    if (r.ok) chain = r.chain
  }
  const tryDelayed = () => {
    delayed.atHeight = chain.height
    const r = spendToLocal(chain, 'delayed', 'Alice', aliceSweep())
    delayed.landed = r.ok
    delayed.reason = r.ok ? 'the chain accepted a signature under local_delayedpubkey after the delay' : r.reason
    if (r.ok) chain = r.chain
  }
  const early = () => {
    chain = advance(chain, TO_SELF_DELAY - 1)
    const r = spendToLocal(chain, 'delayed', 'Alice', aliceSweep())
    delayed.earlyAttempt = { height: chain.height, landed: r.ok, reason: r.ok ? 'accepted' : r.reason }
    if (r.ok) chain = r.chain
    push(chain.height, 'Alice tries to sweep her output early', r.ok ? 'accepted' : r.reason, r.ok ? 'warn' : 'blocked')
  }

  if (scenario === 'honest') {
    push(chain.height, 'Bob takes his to_remote output', `${c.toRemote.amount.toLocaleString('en-US')} sat, at once.`)
    chain = advance(chain, 1)
    tryPenalty()
    push(chain.height, 'Bob looks for a penalty', penalty.reason, 'blocked')
    chain = advance(chain, TO_SELF_DELAY - 1)
    tryDelayed()
    push(chain.height, 'Alice sweeps her to_local after the delay', delayed.reason, delayed.landed ? 'ok' : 'blocked')
  } else if (scenario === 'watched') {
    push(chain.height, 'Bob takes his to_remote output', `${c.toRemote.amount.toLocaleString('en-US')} sat, at once.`)
    chain = advance(chain, 1)
    tryPenalty()
    push(
      chain.height,
      'Bob is watching: he derives the revocation key and sweeps',
      key.ok ? `He held Alice's state-0 secret, derived revocationprivkey, and ${penalty.reason}.` : penalty.reason,
      penalty.landed ? 'ok' : 'blocked',
    )
    chain = advance(chain, TO_SELF_DELAY - 1)
    tryDelayed()
    push(chain.height, 'Alice tries to sweep her to_local after the delay', delayed.reason, delayed.landed ? 'warn' : 'blocked')
  } else {
    push(chain.height, 'Bob is offline', 'Nobody on his side is watching the chain.', 'warn')
    early()
    chain = advance(chain, 1)
    tryDelayed()
    push(chain.height, 'The delay has passed: Alice sweeps her to_local', delayed.reason, delayed.landed ? 'warn' : 'blocked')
    chain = advance(chain, 56)
    const r2 = spendToRemote(chain, 'Bob', signSweep(bob.paymentBasepointSecret, c, 'to_remote', 'Bob'))
    if (r2.ok) chain = r2.chain
    tryPenalty()
    push(
      chain.height,
      'Bob comes back, takes his to_remote, and tries the penalty',
      key.ok
        ? `His ${c.toRemote.amount.toLocaleString('en-US')} sat is still there. His revocation key is right, and the chain refuses it: ${penalty.reason}.`
        : penalty.reason,
      penalty.landed ? 'ok' : 'blocked',
    )
  }
  const final = settled(chain)
  return {
    scenario,
    alice,
    bob,
    channelId,
    commitments,
    revocations,
    broadcastState,
    broadcastChecks: b.checks,
    broadcastAccepted: b.ok,
    broadcastHeight,
    penalty,
    delayed,
    final,
    agreed: { ...BALANCES[latest] },
    steps,
  }
}

// ---------------------------------------------------------------------------
// Stepping, as the swap exhibit does it.
// ---------------------------------------------------------------------------

export interface SteppedChannel {
  run: ChannelRun
  cursor: number
  total: number
}

export function startChannel(scenario: CloseScenario): SteppedChannel {
  const run = runChannel(scenario)
  return { run, cursor: 1, total: run.steps.length }
}

export const channelFinished = (s: SteppedChannel): boolean => s.cursor >= s.total
export const channelNext = (s: SteppedChannel): SteppedChannel => ({ ...s, cursor: Math.min(s.cursor + 1, s.total) })
export const channelAll = (s: SteppedChannel): SteppedChannel => ({ ...s, cursor: s.total })

/** The step at which Alice's commitment reaches the chain. */
export function broadcastStepOf(run: ChannelRun): number {
  return run.steps.findIndex((s) => s.height !== null) + 1
}

export { N }
