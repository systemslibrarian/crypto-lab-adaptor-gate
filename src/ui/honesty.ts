// Exhibit 7 -- the honesty panel (brief act 8). Real / modeled / not implemented,
// the threat model, the negative claims, and the sources.

import { el, card, clear, field } from './dom'
import { VECTOR_COUNTS } from '../crypto/vectors'
import { ADAPTOR_FIXTURES } from '../crypto/fixtures'

export function renderHonesty(root: HTMLElement): void {
  clear(root)

  const intro = card(
    'Not production cryptography — a teaching demo',
    el('p', {
      text:
        'This page runs real BIP-340 Schnorr arithmetic, and the completed signatures it produces ' +
        'are checked by an unmodified library verifier. It is still a teaching demo: keys are ' +
        'generated from values typed into a text box, nothing is constant-time, nothing is ' +
        'persisted, and no part of it should be used to move anything of value.',
    }),
  )
  intro.classList.add('intro')
  root.append(intro)

  const list = el('ul', { class: 'honesty-list reset-list' })
  const row = (tag: 'REAL' | 'MODELED' | 'NOT BUILT', cls: string, text: string) =>
    list.append(
      el(
        'li',
        {},
        el('span', { class: `honesty-tag ${cls}`, text: tag }),
        el('span', { text }),
      ),
    )

  row(
    'REAL',
    'tag-real',
    'secp256k1 arithmetic and BIP-340 tagged hashing, via @noble/curves 2.4.0, checked against ' +
      `BIP-340's own ${VECTOR_COUNTS.total} published test vectors before any lab code was built on it.`,
  )
  row(
    'REAL',
    'tag-real',
    "this lab's adaptor layer: pre-sign, pre-verify, adapt and extract. The signature it finally " +
      "produces is verified by the library's own unmodified BIP-340 verify, never by this lab.",
  )
  row(
    'REAL',
    'tag-real',
    'the nonce-reuse key recovery, run against this lab’s own pre-signing function, and proved ' +
      'by signing a fresh message the library then accepts.',
  )
  row(
    'MODELED',
    'tag-modeled',
    'the ledgers. Two deterministic state machines holding coins whose spend condition is "a valid ' +
      'BIP-340 signature under key P over this message". The signature check is real; there is no ' +
      'chain, script, mempool or fee. A real deployment would lock coins in a 2-of-2 joint key with ' +
      'a timelocked refund — see the MuSig Gate lab — and this lab models the lock so the ' +
      'adaptor arithmetic stays in view.',
  )
  row(
    'MODELED',
    'tag-modeled',
    'timelocks. A step counter that enables a refund path. Not a consensus mechanism.',
  )
  row(
    'MODELED',
    'tag-modeled',
    'PTLC routing. Three hops, real pre-signatures, no channel state, no fees, no network, no onion ' +
      'routing, no retries.',
  )
  row(
    'REAL',
    'tag-real',
    'the Channel exhibit’s keys and secrets: BOLT #3’s revocationpubkey, revocationprivkey and ' +
      'delayed-key derivations, generate_from_seed and the compact secret store, each checked live ' +
      'against BOLT #3’s published Appendix D and E vectors, and every commitment and sweep signed and ' +
      'verified with BIP-340.',
  )
  row(
    'MODELED',
    'tag-modeled',
    'the payment channel. Transactions are data structures with this lab’s own serialization, not ' +
      'Bitcoin transactions: no txid, sighash, script interpreter, mempool, fees, HTLCs or anchors. The ' +
      '2-of-2 funding lock is two BIP-340 signatures rather than a MuSig2 key, to_self_delay is a ' +
      'block-height counter, and the first valid spend of an output wins.',
  )
  row(
    'NOT BUILT',
    'tag-absent',
    'adaptor-signature punishment as in generalized channels (Aumayr et al.). It is named on the Channel ' +
      'exhibit as its extension seam; the Poon–Dryja revocation shown there does not use adaptor signatures.',
  )
  row(
    'NOT BUILT',
    'tag-absent',
    'ECDSA adaptor signatures. They need a different and more involved construction and are not ' +
      'implemented here in any form.',
  )
  row('NOT BUILT', 'tag-absent', 'MuSig2 adaptor signatures, and any multi-party signing at all.')
  row(
    'NOT BUILT',
    'tag-absent',
    'any network, any real chain data, and any real Bitcoin or Lightning node or transaction. The Channel ' +
      'exhibit uses BOLT #3’s key derivations on modeled transactions; it is not a Lightning implementation.',
  )
  row(
    'NOT BUILT',
    'tag-absent',
    'post-quantum or lattice adaptor constructions. They exist; nothing here touches them.',
  )
  root.append(card('What is real, what is modeled, what is absent', list))

  root.append(
    card(
      'Threat model',
      el(
        'ul',
        { class: 'plain-list' },
        el('li', {
          text:
            'The signer is honest but may reuse nonces. That is the Break It exhibit, and the ' +
            'naive mode is never the default.',
        }),
        el('li', {
          text:
            'A counterparty may send a malformed or wrong-T pre-signature. Pre-verification is the ' +
            'only defence and the swap exhibit shows what skipping it costs.',
        }),
        el('li', {
          text: 'The modeled ledgers are assumed honest and live. Nothing here models a reorg, a censoring miner or a stalled chain.',
        }),
        el('li', {
          text:
            'In the Channel exhibit a party may broadcast a revoked state, and the counterparty may be offline. ' +
            'Penalties depend on the victim, or a watchtower, acting within to_self_delay; fee pressure and ' +
            'congestion, which make that harder on a real chain, are not modeled.',
        }),
        el('li', {
          text:
            'The security of an honest pre-signature rests on the discrete logarithm problem in the ' +
            'random-oracle model. Dai, Okamoto and Yamamoto strengthened extractability and ' +
            'formalized on-chain unlinkability (INDOCRYPT 2022); Gerhart, Schröder, Soni and ' +
            'Thyagarajan add pre-verify soundness and re-prove this concrete Schnorr construction ' +
            'under their stronger framework (EUROCRYPT 2024). This lab does not prove every ' +
            'generic definition.',
        }),
      ),
    ),
  )

  root.append(
    card(
      'What this does NOT prove',
      el(
        'ul',
        { class: 'plain-list' },
        el('li', {
          id: 'negative-claim-presig',
          text:
            'A pre-signature alone does not verify as a signature, and it does not reveal t. What ' +
            'it does do is pin WHICH t would complete it — so it is a commitment to the secret, ' +
            'not a leak of it.',
        }),
        el('li', {
          id: 'negative-claim-preverify',
          text:
            'A correct extraction does not mean a swap was safe. Extraction can return exactly the ' +
            'right secret while the counterparty’s pre-signature committed to a different one, ' +
            'and no check on this page raises a failure code for that. There is no code to raise: ' +
            'the absence of one is the exhibit. Only pre-verifying against the T the payment names ' +
            'detects it.',
        }),
        el('li', {
          id: 'negative-claim-revocation',
          text:
            'A commitment the chain accepts is not the state that settles. A revoked commitment carries both ' +
            'valid signatures and passes every check the chain runs; only the counterparty’s stored revocation ' +
            'secret makes it punishable, and only if they act before to_self_delay runs out.',
        }),
        el('li', {
          text:
            'Per-hop decorrelation is an algebraic property of the identifiers only. It does not ' +
            'make a routed payment private: amounts, timing and topology all still correlate, and ' +
            'none of them are modeled here.',
        }),
        el('li', {
          text:
            'Passing this lab’s fixtures does not establish conformance to anything. There are ' +
            `no official adaptor vectors to conform to, so the ${ADAPTOR_FIXTURES.length - 1} correct ` +
            'fixtures here are self-derived and cross-checked against an independent ' +
            're-implementation — which is evidence, not certification.',
        }),
      ),
    ),
  )

  root.append(
    card(
      'This lab does not teach Schnorr',
      el(
        'p',
        {},
        document.createTextNode('It assumes it. A BIP-340 signature is '),
        el('code', { text: 's = k + e·d' }),
        document.createTextNode(
          ' with the nonce point and key committed into the challenge; if that is unfamiliar, start with ',
        ),
        el(
          'a',
          {
            href: 'https://systemslibrarian.github.io/crypto-lab-schnorr-forge/',
            target: '_blank',
            rel: 'noopener noreferrer',
          },
          document.createTextNode('Schnorr Forge'),
        ),
        document.createTextNode(
          ' and come back. For the 2-of-2 joint key this lab models as a single-key lock, see ',
        ),
        el(
          'a',
          {
            href: 'https://systemslibrarian.github.io/crypto-lab-musig-gate/',
            target: '_blank',
            rel: 'noopener noreferrer',
          },
          document.createTextNode('MuSig Gate'),
        ),
        document.createTextNode('.'),
      ),
    ),
  )

  root.append(
    card(
      'Sources',
      el(
        'ul',
        { class: 'plain-list' },
        el('li', {
          text:
            'BIP-340, Schnorr Signatures for secp256k1 — the specification, and the ' +
            'test-vectors.csv this page runs.',
        }),
        el('li', {
          text:
            'Aumayr, Ersoy, Erwig, Faust, Hostáková, Maffei, Moreno-Sanchez and Riahi, ' +
            '"Generalized Channels from Limited Blockchain Scripts and Adaptor Signatures", ' +
            'ASIACRYPT 2021, pp. 635-664 (ePrint 2020/476) — the game-based security ' +
            'definitions the field standardised on. Their paper describes itself as the first ' +
            'standalone formalization; priority is contested. Fournier, "One-Time Verifiably ' +
            'Encrypted Signatures A.K.A. Adaptor Signatures" (2019) claims the same ground and ' +
            'predates it, and Aumayr et al. cite it as concurrent and weaker while Gerhart ' +
            'et al. do not cite it at all. Both are reported here rather than adjudicated.',
        }),
        el('li', {
          text:
            'Dai, Okamoto and Yamamoto, "Stronger Security and Generic Constructions for ' +
            'Adaptor Signatures", INDOCRYPT 2022, LNCS 13774, pp. 52-77, ' +
            'doi:10.1007/978-3-031-22912-1_3 — stronger extractability and the first ' +
            'formalization of on-chain unlinkability between the 2021 and 2024 frameworks.',
        }),
        el('li', {
          text:
            'Gerhart, Schröder, Soni and Thyagarajan, "Foundations of Adaptor Signatures", ' +
            'EUROCRYPT 2024, LNCS 14652 (Part II), pp. 161-189 (ePrint 2024/1809) — ' +
            'pre-verify soundness and strengthened definitions, with the concrete Schnorr ' +
            'adaptor construction re-proved.',
        }),
        el('li', {
          text:
            'Poon and Dryja, "The Bitcoin Lightning Network: Scalable Off-Chain Instant Payments", draft 0.5.9.2, ' +
            '14 January 2016 — revocable commitments and the breach remedy, the idea behind the Channel exhibit.',
        }),
        el('li', {
          text:
            'BOLT #3, lightning/bolts 03-transactions.md at commit 191462825ae3 — the revocation and delayed key ' +
            'derivations, per-commitment secrets, and the Appendix D and E vectors the Channel exhibit runs.',
        }),
        el('li', {
          text:
            'Poelstra, "Scriptless Scripts", slides, MIT Bitcoin Expo, 4 March 2017, with the ' +
            'construction itself first appearing in "Lightning in Scriptless Scripts" on the ' +
            'mimblewimble mailing list, 20 March 2017. Background, never a specification.',
        }),
      ),
      field('library', '@noble/curves 2.4.0 (secp256k1, schnorr)'),
      field('vector file', 'bip-0340/test-vectors.csv, bitcoin/bips, fetched 2026-09-29'),
      field('channel vectors', 'BOLT #3 Appendix D and E, lightning/bolts at 191462825ae3, fetched 2027-01-01'),
    ),
  )
}
