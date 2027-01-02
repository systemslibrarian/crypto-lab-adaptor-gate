// Exhibit 4 -- the payment channel: revocation and penalty, Poon–Dryja style.
//
// Driven one event at a time, like the swap: the order is the lesson. A channel moves
// from state to state by signing the new state and revoking the old one, and the
// revocation is a secret handed over, not a transaction cancelled -- so an old state
// stays perfectly valid and perfectly broadcastable. What stops it is a counterparty
// who is watching and who uses the secret in time. All three endings are computed by
// the same run; nothing on this panel is a canned verdict.

import {
  startChannel,
  channelNext,
  channelAll,
  channelFinished,
  broadcastStepOf,
  BALANCES,
  CAPACITY,
  TO_SELF_DELAY,
  sweepMessage,
  type CloseScenario,
  type SteppedChannel,
  type ChannelRun,
} from '../crypto/channel'
import {
  generateFromSeed,
  ShachainStore,
  derivePubkey,
  derivePrivkey,
  revocationPubkey,
  revocationPrivkey,
  perCommitmentPoint,
} from '../crypto/bolt3'
import {
  BOLT3_COMMIT,
  BOLT3_URL,
  generationVectors,
  storageVectors,
  keyDerivationVectors,
} from '../crypto/bolt3-vectors'
import { hex, compressed, fromCompressed, mulG, numTo32 } from '../crypto/secp'
import {
  el,
  field,
  verdict,
  card,
  clear,
  short,
  pill,
  inspect,
  trustRail,
  story,
  actions,
  button,
  tableWrap,
} from './dom'

const SCENARIOS: { id: CloseScenario; label: string }[] = [
  { id: 'honest', label: 'Alice closes honestly with the latest state' },
  { id: 'watched', label: 'Alice broadcasts a revoked state, Bob is watching' },
  { id: 'offline', label: 'Alice broadcasts a revoked state, Bob is offline past the delay' },
]

let scenario: CloseScenario = 'honest'
let stepped: SteppedChannel = startChannel(scenario)

export function channelUiState(): { close: CloseScenario; cursor: number } {
  return { close: scenario, cursor: stepped.cursor }
}

export function setChannelUiState(close: string | null, cursor?: number): void {
  scenario = SCENARIOS.some((s) => s.id === close) ? (close as CloseScenario) : 'honest'
  stepped = startChannel(scenario)
  if (cursor !== undefined) stepped = { ...stepped, cursor: Math.max(1, Math.min(cursor, stepped.total)) }
}

let onChange: (() => void) | null = null
export function setChannelOnChange(fn: () => void): void {
  onChange = fn
}

function rerender(): void {
  const panel = document.getElementById('panel-channel')
  if (panel) renderChannel(panel)
  onChange?.()
}

const sat = (n: number): string => `${n.toLocaleString('en-US')} sat`

export function renderChannel(root: HTMLElement): void {
  clear(root)
  const run = stepped.run

  const intro = card(null)
  intro.classList.add('intro', 'opening')
  intro.append(
    story(
      'Alice and Bob share one locked output and pay each other by agreeing new splits of it, ' +
        'off the chain. Every time they move to a new split, each hands the other a secret that ' +
        'revokes the old one. The old split is not deleted and does not stop working: anyone can ' +
        'still broadcast it. The secret is what lets the other side punish that, by taking ' +
        'everything, as long as they act before a delay runs out.',
    ),
  )
  intro.append(
    actions(
      button('Next event', { id: 'btn-channel-next', primary: true, disabled: channelFinished(stepped) }, () => {
        stepped = channelNext(stepped)
        rerender()
      }),
      button('Run to the end', { id: 'btn-channel-all', disabled: channelFinished(stepped) }, () => {
        stepped = channelAll(stepped)
        rerender()
      }),
      button('Reset exhibit', { id: 'btn-channel-reset' }, () => {
        scenario = 'honest'
        stepped = startChannel(scenario)
        rerender()
      }),
    ),
  )
  intro.append(
    el('p', {
      class: 'note hint',
      text: `Event ${stepped.cursor} of ${stepped.total}. Each press advances exactly one signing, revocation or chain event.`,
    }),
  )
  intro.append(
    trustRail(
      { kind: 'real', text: 'BIP-340 signatures, and BOLT #3 key derivation and per-commitment secrets' },
      { kind: 'modeled', text: 'transactions as data, the chain, and block heights as a counter' },
    ),
  )
  root.append(intro)

  root.append(chooser())
  root.append(statesTable(run))
  root.append(sequence())
  if (stepped.cursor >= broadcastStepOf(run)) root.append(checks(run))
  if (channelFinished(stepped)) root.append(outcome(run))
  root.append(values(run))
  root.append(vectorsCard())
  root.append(seam())
}

function chooser(): HTMLElement {
  const row = el('div', { class: 'radio-opts' })
  for (const s of SCENARIOS) {
    const id = `channel-close-${s.id}`
    const input = el('input', { type: 'radio', name: 'channel-close', id, value: s.id }) as HTMLInputElement
    input.checked = scenario === s.id
    input.addEventListener('change', () => {
      scenario = s.id
      stepped = startChannel(scenario)
      rerender()
      document.getElementById(id)?.focus()
    })
    row.append(el('label', { for: id }, input, document.createTextNode(` ${s.label}`)))
  }
  const fs = el('fieldset', { class: 'radio-row' })
  fs.append(el('legend', { text: 'How the channel closes' }), row)
  return card(
    'Choose the ending',
    fs,
    el('p', {
      class: 'note',
      text:
        `The delay is ${TO_SELF_DELAY} blocks, about a day. The two revoked-state endings broadcast the ` +
        'same transaction; the only difference between them is whether Bob acts inside the delay.',
    }),
  )
}

function statesTable(run: ChannelRun): HTMLElement {
  // A state counts as revoked on screen only once the event that revoked it has been shown.
  const shown = run.steps.slice(0, stepped.cursor).map((s) => s.title)
  const tbl = el('table', { class: 'lanes' })
  tbl.append(
    el('caption', { id: 'channel-states-caption', text: 'The agreed states, as of this event' }),
    el(
      'thead',
      {},
      el(
        'tr',
        {},
        el('th', { scope: 'col', text: 'state' }),
        el('th', { scope: 'col', text: 'Alice' }),
        el('th', { scope: 'col', text: 'Bob' }),
        el('th', { scope: 'col', text: 'status' }),
      ),
    ),
  )
  const body = el('tbody')
  BALANCES.forEach((b, n) => {
    if (!shown.includes(`Sign state ${n}`)) return
    const revoked = shown.includes(`Alice revokes state ${n}`) && shown.includes(`Bob revokes state ${n}`)
    body.append(
      el(
        'tr',
        { 'data-state': String(n), 'data-revoked': String(revoked) },
        el('th', { scope: 'row', text: String(n) }),
        el('td', { text: sat(b.Alice) }),
        el('td', { text: sat(b.Bob) }),
        el('td', {}, revoked ? pill('info', 'revoked: both secrets handed over') : pill('ok', 'current')),
      ),
    )
  })
  if (!body.children.length) {
    body.append(el('tr', {}, el('td', { colspan: '4', text: 'No state has been signed yet.' })))
  }
  tbl.append(body)
  return card('Channel states', tableWrap('channel-states-caption', tbl))
}

function sequence(): HTMLElement {
  const list = el('ol', { class: 'steps reset-list', id: 'channel-steps' })
  for (const s of stepped.run.steps.slice(0, stepped.cursor)) {
    const item = el(
      'li',
      { class: `step ${s.n === stepped.cursor ? 'is-current' : ''}`, 'data-height': s.height === null ? '' : String(s.height) },
      el('span', { class: 'step-n', text: String(s.n) }),
      el('span', { class: 'step-title', text: s.height === null ? s.title : `${s.title} (height ${s.height})` }),
      el('span', { class: 'step-detail', text: s.detail }),
    )
    const cls = s.status === 'warn' ? 'alarm' : s.status
    const word = s.status === 'ok' ? 'DONE' : s.status === 'blocked' ? 'REFUSED' : 'WARNING'
    item.append(el('span', { class: `step-status is-${cls}`, text: word }))
    list.append(item)
  }
  const c = card('The sequence, in order', list)
  if (!channelFinished(stepped)) {
    c.append(
      el('p', {
        class: 'note',
        role: 'status',
        'aria-live': 'polite',
        text: `${stepped.total - stepped.cursor} event(s) still to come.`,
      }),
    )
  }
  return c
}

function checks(run: ChannelRun): HTMLElement {
  const list = el('ul', { class: 'plain-list', id: 'channel-broadcast-checks' })
  for (const k of run.broadcastChecks) {
    list.append(
      el(
        'li',
        { 'data-enforced': String(k.ok), 'data-check': k.id },
        pill(k.ok ? 'ok' : 'fail', k.ok ? 'passes' : 'fails'),
        document.createTextNode(` ${k.label}`),
      ),
    )
  }
  const passed = run.broadcastChecks.filter((k) => k.ok).length
  return card(
    `What the chain checked on Alice's state-${run.broadcastState} broadcast`,
    list,
    el('p', {
      class: 'note',
      id: 'channel-checks-summary',
      text:
        `${passed} of ${run.broadcastChecks.length} checks pass. None of them can ask whether the state was revoked: ` +
        'revocation lives in a secret Bob holds, not in anything the chain can see.',
    }),
  )
}

function outcome(run: ChannelRun): HTMLElement {
  const c = card('Outcome')
  c.append(
    el(
      'p',
      { class: 'pill-row', id: 'channel-final' },
      pill('info', `on the chain: Alice ${sat(run.final.Alice)}, Bob ${sat(run.final.Bob)}`),
      document.createTextNode(' '),
      pill('info', `last agreed state: Alice ${sat(run.agreed.Alice)}, Bob ${sat(run.agreed.Bob)}`),
    ),
  )
  const same = run.final.Alice === run.agreed.Alice && run.final.Bob === run.agreed.Bob
  if (run.scenario === 'honest' && same) {
    c.append(
      verdict(
        'pass',
        'The latest state paid out',
        'Bob had no revocation secret for it, because it was never revoked, so no penalty was possible. Alice waited out the delay for her own output.',
      ),
    )
  } else if (run.penalty.landed && run.final.Alice === 0) {
    c.append(
      verdict(
        'pass',
        `PENALTY: BOB TOOK ALL ${sat(CAPACITY).toUpperCase()}`,
        `Alice broadcast state ${run.broadcastState} and lost her whole balance in it, not just the difference.`,
      ),
      el(
        'div',
        { class: 'callout callout-danger', id: 'channel-negative-claim' },
        el('span', { class: 'callout-label', text: 'What this does NOT prove' }),
        el('p', {
          text:
            'A transaction the chain accepts is not the transaction that settles. Alice’s broadcast ' +
            'passed every check the chain runs: both funding signatures verify, the digest ' +
            'recomputes, the outputs add up, the delay is the agreed one. It was fully valid, and it ' +
            'lost everything, because validity is not finality in a revocable channel. Nothing about ' +
            'the transaction marks it as revoked; only Bob’s stored secret does.',
        }),
      ),
    )
  } else if (!run.penalty.landed && run.scenario === 'offline') {
    const stolen = run.final.Alice - run.agreed.Alice
    c.append(
      verdict(
        'alarm',
        `THE REVOKED STATE WON: ALICE TOOK ${sat(stolen).toUpperCase()} MORE THAN SHE WAS OWED`,
        `Bob's revocation key was correct and arrived at height ${run.penalty.atHeight}. Alice's delayed sweep had already landed at height ${run.delayed.atHeight}.`,
      ),
      el(
        'div',
        { class: 'callout callout-danger', id: 'channel-offline-claim' },
        el('span', { class: 'callout-label', text: 'What this does NOT prove' }),
        el('p', {
          text:
            'Revocation does not make an old state unusable. Every check passed, Bob held the right ' +
            'secret and derived the right key, and the revoked state still won, because he was not ' +
            `watching during the ${TO_SELF_DELAY}-block delay. Revocation deters only a counterparty ` +
            'who is watching the chain, or who has paid a watchtower to watch it for them.',
        }),
      ),
    )
  } else {
    c.append(verdict('fail', 'Unexpected outcome', `${run.penalty.reason} / ${run.delayed.reason}`))
  }
  return c
}

function values(run: ChannelRun): HTMLElement {
  const c = run.commitments[run.broadcastState].Alice
  const pk = run.penalty.key
  const revealed = run.revocations.filter((r) => r.revealedBy === 'Alice')
  return inspect(
    'Inspect exact values',
    el('p', {
      class: 'note',
      text:
        `Alice's commitment for state ${run.broadcastState}, the one that reaches the chain. Points are 33-byte ` +
        'compressed, as BOLT #3 hashes them; BIP-340 signs and verifies under the x-only half.',
    }),
    field("Bob's revocation basepoint", short(hex(compressed(run.bob.revocationBasepoint)), 16), '', hex(compressed(run.bob.revocationBasepoint))),
    field("Alice's delayed-payment basepoint", short(hex(compressed(run.alice.delayedBasepoint)), 16), '', hex(compressed(run.alice.delayedBasepoint))),
    field("Alice's per-commitment point for this state", short(hex(c.perCommitmentPoint), 16), '', hex(c.perCommitmentPoint)),
    field('revocationpubkey on to_local', short(hex(c.toLocal.revocationPubkey), 16), 'tone-t', hex(c.toLocal.revocationPubkey)),
    field('local_delayedpubkey on to_local', short(hex(c.toLocal.delayedPubkey), 16), '', hex(c.toLocal.delayedPubkey)),
    field('to_remote key (Bob’s payment basepoint)', short(hex(c.toRemote.key), 16), '', hex(c.toRemote.key)),
    field('commitment digest', short(hex(c.digest), 16), '', hex(c.digest)),
    field("Alice's funding key (x-only)", short(hex(run.alice.fundingPubkey), 16), '', hex(run.alice.fundingPubkey)),
    field("Bob's funding key (x-only)", short(hex(run.bob.fundingPubkey), 16), '', hex(run.bob.fundingPubkey)),
    field("Alice's funding signature", short(hex(c.sigs.Alice), 16), '', hex(c.sigs.Alice)),
    field("Bob's funding signature", short(hex(c.sigs.Bob), 16), '', hex(c.sigs.Bob)),
    ...revealed.map((r) =>
      field(`secret Alice revealed for state ${r.stateNumber}`, short(hex(r.secret), 16), 'tone-t', hex(r.secret)),
    ),
    field(
      'revocationprivkey Bob derived',
      pk.ok ? short(hex(numTo32(pk.secret)), 16) : `(none: ${pk.reason})`,
      'tone-t',
      pk.ok ? hex(numTo32(pk.secret)) : undefined,
    ),
    field(
      'penalty sweep message',
      short(hex(sweepMessage(c, 'revocation', 'Bob')), 16),
      '',
      hex(sweepMessage(c, 'revocation', 'Bob')),
    ),
    field(
      'penalty signature',
      run.penalty.signature ? short(hex(run.penalty.signature), 16) : '(never made)',
      '',
      run.penalty.signature ? hex(run.penalty.signature) : undefined,
    ),
    field('confirmed at height', String(run.broadcastHeight), '', String(run.broadcastHeight)),
    field('to_self_delay, in blocks', String(TO_SELF_DELAY), '', String(TO_SELF_DELAY)),
    el('p', {
      class: 'note',
      text:
        'Transactions here are data structures with this lab’s own serialization and digest, not Bitcoin ' +
        'transactions: no txid, sighash, script interpreter, mempool, fees, dust limit, HTLCs or anchors. The ' +
        'funding lock is modeled as both parties’ BIP-340 signatures over the digest rather than a MuSig2 key ' +
        '(BOLT #3 itself uses ECDSA in a 2-of-2 script). The to_local output’s two paths are a rule the chain ' +
        'model enforces with the library’s verify and a height counter, and the first valid spend wins. The ' +
        'keys are toy values derived from fixed labels, so every reader sees the same run.',
    }),
  )
}

/** BOLT #3 Appendix D and E, computed live beside the values the specification prints. */
function vectorsCard(): HTMLElement {
  type Row = { name: string; expected: string; computed: string }
  const rows: Row[] = []
  const e = keyDerivationVectors()
  const B = fromCompressed(e.basePoint)
  const P = fromCompressed(e.perCommitmentPoint)
  rows.push(
    { name: 'E: base_point from base_secret', expected: hex(e.basePoint), computed: hex(compressed(mulG(e.baseSecret))) },
    { name: 'E: per_commitment_point from per_commitment_secret', expected: hex(e.perCommitmentPoint), computed: hex(compressed(perCommitmentPoint(e.perCommitmentSecret))) },
    { name: 'E: derivation of pubkey from basepoint and per_commitment_point', expected: hex(e.localpubkey), computed: hex(compressed(derivePubkey(B, P))) },
    { name: 'E: derivation of private key from basepoint secret and per_commitment_secret', expected: hex(numTo32(e.localprivkey)), computed: hex(numTo32(derivePrivkey(e.baseSecret, P))) },
    { name: 'E: derivation of revocation pubkey from basepoint and per_commitment_point', expected: hex(e.revocationpubkey), computed: hex(compressed(revocationPubkey(B, P))) },
    { name: 'E: derivation of revocation secret from basepoint_secret and per_commitment_secret', expected: hex(numTo32(e.revocationprivkey)), computed: hex(numTo32(revocationPrivkey(e.baseSecret, e.perCommitmentSecret))) },
  )
  for (const g of generationVectors()) {
    rows.push({ name: `D: ${g.name}`, expected: hex(g.output), computed: hex(generateFromSeed(g.seed, g.index)) })
  }
  for (const s of storageVectors()) {
    const store = new ShachainStore()
    const got = s.steps.map((step) => (store.insert(step.secret, step.index).ok ? 'OK' : 'ERROR')).join(' ')
    rows.push({ name: `D: ${s.name}`, expected: s.steps.map((step) => (step.expectOk ? 'OK' : 'ERROR')).join(' '), computed: got })
  }
  const tbl = el('table', { id: 'channel-kat-table' })
  tbl.append(
    el('caption', {
      id: 'channel-kat-caption',
      text:
        `BOLT #3 Appendix E (key derivation) and Appendix D (per-commitment secret generation and storage), ` +
        `${rows.length} rows, parsed from 03-transactions.md at commit ${BOLT3_COMMIT.slice(0, 12)}. Both values are printed on every row.`,
    }),
    el(
      'thead',
      {},
      el(
        'tr',
        {},
        el('th', { scope: 'col', text: 'vector' }),
        el('th', { scope: 'col', text: 'expected (BOLT #3)' }),
        el('th', { scope: 'col', text: 'computed here' }),
        el('th', { scope: 'col', text: 'result' }),
      ),
    ),
  )
  const body = el('tbody')
  let pass = 0
  for (const r of rows) {
    const ok = r.expected === r.computed
    if (ok) pass++
    body.append(
      el(
        'tr',
        {},
        el('th', { scope: 'row', text: r.name }),
        el('td', { class: 'mono', 'data-full': r.expected, text: r.expected.includes(' ') ? r.expected : short(r.expected, 10) }),
        el('td', { class: 'mono', 'data-full': r.computed, text: r.computed.includes(' ') ? r.computed : short(r.computed, 10) }),
        el('td', {}, pill(ok ? 'ok' : 'fail', ok ? 'match' : 'MISMATCH')),
      ),
    )
  }
  tbl.append(body)
  return inspect(
    'BOLT #3 test vectors, run live',
    el('p', { id: 'channel-kat-summary', text: `${pass} of ${rows.length} rows match the specification.` }),
    tableWrap('channel-kat-caption', tbl),
    el(
      'p',
      { class: 'note' },
      document.createTextNode('Source: '),
      el('a', { href: BOLT3_URL, target: '_blank', rel: 'noopener noreferrer' }, document.createTextNode('BOLT #3, 03-transactions.md')),
      document.createTextNode(', Appendix D and Appendix E, vendored byte-for-byte in src/vectors/.'),
    ),
  )
}

function seam(): HTMLElement {
  return card(
    'Where adaptor signatures come in',
    el('p', {
      id: 'channel-seam',
      text:
        'This channel needs no adaptor signatures: Poon–Dryja punishment works because each side holds its ' +
        'own commitment, so whoever broadcasts one is identified by which one it is. Aumayr et al.’s ' +
        'generalized channels (ASIACRYPT 2021, in Further reading) use one shared commit transaction per ' +
        'update instead. Each party gives the other a pre-signature on it bound to the receiver’s ' +
        '“publishing” point, so completing and publishing it hands the signer the publisher’s secret ' +
        '— the same leak the Relation exhibit shows. Bob can then take the commit output on the punishment path only if he ' +
        'knows both Alice’s revocation secret and her publishing secret, which is what stops a cheater from ' +
        'punishing an honest party with an old shared state. That construction is not built here. The ' +
        'pre-sign, adapt and extract it needs are this lab’s own, so it is this exhibit’s extension seam.',
    }),
  )
}
