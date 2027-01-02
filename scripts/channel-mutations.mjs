/**
 * One deliberate mistake per entry, in the mechanism behind the Channel exhibit: BOLT #3's
 * key derivations and per-commitment secrets, the receiver's checks on a revealed secret,
 * the chain model's spend rules, and the penalty. check-challenge-mutations.mjs applies them
 * one at a time (`npm run test:channel-mutations`) and requires the named test to fail.
 */
export const sourceFile = 'src/crypto/channel.ts';
export const testFile = 'src/crypto/channel.test.ts';
const bolt3 = 'src/crypto/bolt3.ts';

const revocationKat = 'revocation keys reproduce BOLT #3 Appendix E';
const delayedKat = 'delayed keys reproduce BOLT #3 Appendix E';
const secretKat = 'per-commitment secrets reproduce BOLT #3 Appendix D';
const index = 'commitment n uses index 2^48 - 1 - n';
const storage = 'the store refuses a secret that does not derive the ones it holds (Appendix D storage)';
const mismatch = 'a revealed secret that does not match its point is refused';
const keyMix = "the revocation key on Alice's commitment mixes Bob's basepoint with Alice's per-commitment point";
const missingSig = 'a commitment missing a valid signature is refused';
const tampered = 'a tampered balance is refused';
const capacity = 'outputs that do not add up to the capacity are refused, even when both sign them';
const second = 'a second commitment cannot be broadcast';
const delay = 'the delayed path waits for to_self_delay';
const wrongKey = 'a sweep signed with the wrong key is refused';
const wrongStored = "a stored secret that does not derive the output's revocation key is refused";
const watched = 'a watching victim takes everything from a revoked broadcast';
const offline = 'an offline victim loses the difference once the delay has passed';

export const mutations = [
  // BOLT #3 derivations, each held to the published vectors.
  { name: 'the revocation key hashes the two points in one order for both terms', owner: revocationKat, file: bolt3,
    before: 'const a = mul(revocationBasepoint, tweak(revocationBasepoint, perCommitmentPt), ',
    after: 'const a = mul(revocationBasepoint, tweak(perCommitmentPt, revocationBasepoint), ' },
  { name: 'the revocation secret drops the per-commitment term’s hash', owner: revocationKat, file: bolt3,
    before: '+ pcs * tweak(pcp, basepoint)),',
    after: '+ pcs),' },
  { name: 'the delayed key hashes basepoint before point', owner: delayedKat, file: bolt3,
    before: 'basepoint.add(mulG(tweak(perCommitmentPt, basepoint), ',
    after: 'basepoint.add(mulG(tweak(basepoint, perCommitmentPt), ' },
  { name: 'flip(B) counts bits from the top of the byte', owner: secretKat, file: bolt3,
    before: 'p[b >> 3] ^= 1 << (b & 7)',
    after: 'p[b >> 3] ^= 1 << (7 - (b & 7))' },
  { name: 'the commitment index counts up from zero', owner: index, file: bolt3,
    before: 'return FIRST_INDEX - BigInt(n)',
    after: 'return BigInt(n)' },
  { name: 'the store skips its double-check', owner: storage, file: bolt3,
    before: 'if (!bytesEqual(derived, k.secret)) {',
    after: 'if (!bytesEqual(derived, derived)) {' },

  // Building the channel and receiving revocations.
  { name: 'a revealed secret is stored without checking its point', owner: mismatch,
    before: 'if (hex(point) !== hex(expectedPoint)) {',
    after: 'if (false && hex(point) !== hex(expectedPoint)) {' },
  { name: 'the commitment uses the holder’s own revocation basepoint', owner: keyMix,
    before: 'revocationPubkey: compressed(revocationPubkey(counterparty.revocationBasepoint, pcp)),',
    after: 'revocationPubkey: compressed(revocationPubkey(holder.revocationBasepoint, pcp)),' },

  // What the chain model checks on a broadcast.
  { name: 'Bob’s funding signature is not checked', owner: missingSig,
    before: 'ok: verify(c.sigs.Bob, c.digest, chain.fundingPubkeys.Bob) },',
    after: 'ok: true },' },
  { name: 'the digest is not recomputed', owner: tampered,
    before: 'ok: hex(commitmentDigest(body)) === hex(c.digest) },',
    after: 'ok: body !== null },' },
  { name: 'the outputs are not summed against the capacity', owner: capacity,
    before: 'ok: c.toLocal.amount + c.toRemote.amount === CAPACITY },',
    after: 'ok: c.toLocal.amount + c.toRemote.amount > 0 },' },
  { name: 'the funding output can be spent twice', owner: second,
    before: "ok: chain.confirmed === null },",
    after: "ok: chain.height > 0 }," },

  // The spend rules on to_local.
  { name: 'the delayed path ignores the timelock', owner: delay,
    before: 'if (chain.height < opens) {',
    after: 'if (chain.height < opens - opens) {' },
  { name: 'to_local refuses a second spend only on the same path', owner: watched,
    before: '  if (chain.toLocalSpent) {\n    return { ok: false, reason: `to_local was already spent',
    after: '  if (chain.toLocalSpent && chain.toLocalSpent.path === path) {\n    return { ok: false, reason: `to_local was already spent' },
  { name: 'a sweep’s signature is not checked', owner: wrongKey,
    before: 'if (!verify(sig, sweepMessage(c, path, by), xOnlyOf(key))) {',
    after: 'if (!verify(sig, sweepMessage(c, path, by), xOnlyOf(key)) && false) {' },

  // The penalty and the payout.
  { name: 'the penalty looks up the secret of the next state', owner: watched,
    before: 'const pcs = store.lookup(indexForCommitment(c.stateNumber))',
    after: 'const pcs = store.lookup(indexForCommitment(c.stateNumber + 1))' },
  { name: 'the penalty key is not compared with the output', owner: wrongStored,
    before: 'if (hex(compressed(mulG(secret))) !== hex(c.toLocal.revocationPubkey)) {',
    after: 'if (false && hex(compressed(mulG(secret))) !== hex(c.toLocal.revocationPubkey)) {' },
  { name: 'to_local is paid to the commitment’s holder whoever spent it', owner: watched,
    before: 'if (chain.toLocalSpent) out[chain.toLocalSpent.by] += c.toLocal.amount',
    after: 'if (chain.toLocalSpent) out[c.holder] += c.toLocal.amount' },
  { name: 'Alice’s delayed sweep is never attempted while Bob is away', owner: offline,
    before: '    early()\n    chain = advance(chain, 1)\n    tryDelayed()\n',
    after: '    early()\n    chain = advance(chain, 1)\n' },
];
