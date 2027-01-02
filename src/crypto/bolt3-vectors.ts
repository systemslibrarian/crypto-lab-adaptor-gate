// Parse BOLT #3 Appendix D and Appendix E, vendored byte-for-byte in
// src/vectors/bolt3-appendix-d-e.md. Imported as raw text so the page and the test
// runner read exactly the same bytes, and every expected value comes from the
// specification's own text rather than from a constant typed into this lab.

import text from '../vectors/bolt3-appendix-d-e.md?raw'
import { fromHex } from './secp'

export const BOLT3_COMMIT = '191462825ae341f0a27098765c075f01ca9bc6c2'
export const BOLT3_URL = `https://github.com/lightning/bolts/blob/${BOLT3_COMMIT}/03-transactions.md`
/** sha256 of the vendored excerpt (lines 1723-2000 of 03-transactions.md at BOLT3_COMMIT). */
export const BOLT3_EXCERPT_SHA256 = 'f8850265a8544fd4d77e75a6295f14ba6c551ffb2ee1ecf9020d87125069dc32'

export const BOLT3_TEXT: string = text

export interface GenerationVector {
  name: string
  seed: Uint8Array
  index: bigint
  output: Uint8Array
}

export interface StorageStep {
  index: bigint
  secret: Uint8Array
  expectOk: boolean
}

export interface StorageVector {
  name: string
  steps: StorageStep[]
}

export interface KeyDerivationVectors {
  baseSecret: bigint
  perCommitmentSecret: Uint8Array
  basePoint: Uint8Array
  perCommitmentPoint: Uint8Array
  localpubkey: Uint8Array
  localprivkey: bigint
  revocationpubkey: Uint8Array
  revocationprivkey: bigint
}

type Line = { key: string; value: string }

function lines(section: string): Line[] {
  const out: Line[] = []
  for (const raw of section.split(/\r?\n/)) {
    const m = /^\s*([a-z_]+|I):\s*(.+?)\s*$/.exec(raw)
    if (m) out.push({ key: m[1], value: m[2] })
  }
  return out
}

const hex = (v: string): Uint8Array => fromHex(v.replace(/^0x/i, ''))
const num = (v: string): bigint => BigInt(v)

function sections(): { d: string; e: string } {
  const at = BOLT3_TEXT.indexOf('# Appendix E')
  if (at < 0 || !BOLT3_TEXT.startsWith('# Appendix D')) throw new Error('vendored BOLT #3 excerpt is not Appendix D then E')
  return { d: BOLT3_TEXT.slice(0, at), e: BOLT3_TEXT.slice(at) }
}

export function generationVectors(): GenerationVector[] {
  const d = sections().d
  const gen = d.slice(0, d.indexOf('## Storage Tests'))
  const out: GenerationVector[] = []
  let cur: Partial<GenerationVector> = {}
  for (const { key, value } of lines(gen)) {
    if (key === 'name') cur = { name: value }
    else if (key === 'seed') cur.seed = hex(value)
    else if (key === 'I') cur.index = num(value)
    else if (key === 'output') {
      out.push({ ...(cur as GenerationVector), output: hex(value) })
      cur = {}
    }
  }
  return out
}

export function storageVectors(): StorageVector[] {
  const d = sections().d
  const st = d.slice(d.indexOf('## Storage Tests'))
  const out: StorageVector[] = []
  let cur: StorageVector | null = null
  let step: Partial<StorageStep> = {}
  for (const { key, value } of lines(st)) {
    if (key === 'name') {
      cur = { name: value, steps: [] }
      out.push(cur)
    } else if (key === 'I') step = { index: num(value) }
    else if (key === 'secret') step.secret = hex(value)
    else if (key === 'output' && cur) {
      if (value !== 'OK' && value !== 'ERROR') throw new Error(`unexpected storage output ${value}`)
      cur.steps.push({ ...(step as StorageStep), expectOk: value === 'OK' })
      step = {}
    }
  }
  return out
}

export function keyDerivationVectors(): KeyDerivationVectors {
  const map = new Map<string, string>()
  for (const { key, value } of lines(sections().e)) if (key !== 'name') map.set(key, value)
  const get = (k: string): string => {
    const v = map.get(k)
    if (!v) throw new Error(`Appendix E has no ${k}`)
    return v
  }
  return {
    baseSecret: num(get('base_secret')),
    perCommitmentSecret: hex(get('per_commitment_secret')),
    basePoint: hex(get('base_point')),
    perCommitmentPoint: hex(get('per_commitment_point')),
    localpubkey: hex(get('localpubkey')),
    localprivkey: num(get('localprivkey')),
    revocationpubkey: hex(get('revocationpubkey')),
    revocationprivkey: num(get('revocationprivkey')),
  }
}
