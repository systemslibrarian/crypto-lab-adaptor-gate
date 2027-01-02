import './styles.css'
import {
  renderRelation,
  initRelation,
  relationState,
  setRelationState,
  setRelationOnChange,
  type Stage,
} from './ui/relation'
import { renderSwap, swapUiState, setSwapUiState, setSwapOnChange } from './ui/swap'
import { renderPtlc, ptlcUiState, setPtlcUiState, setPtlcOnChange } from './ui/ptlc'
import { renderChannel, channelUiState, setChannelUiState, setChannelOnChange } from './ui/channel'
import { renderBreakIt, breakUiState, setBreakUiState, setBreakOnChange } from './ui/breakit'
import { renderVectors } from './ui/vectors'
import { renderHonesty } from './ui/honesty'
import { mountAdaptorGateChallenge } from './student-challenge'

type PanelId = 'relation' | 'swap' | 'ptlc' | 'channel' | 'break' | 'vectors' | 'honesty'

const PANELS: PanelId[] = ['relation', 'swap', 'ptlc', 'channel', 'break', 'vectors', 'honesty']

const RENDERERS: Record<PanelId, (root: HTMLElement) => void> = {
  relation: renderRelation,
  swap: renderSwap,
  ptlc: renderPtlc,
  channel: renderChannel,
  break: renderBreakIt,
  vectors: renderVectors,
  honesty: renderHonesty,
}

const rendered = new Set<PanelId>()
/** The seven exhibits, and last the Python Challenge, which keeps its own state. */
type TabId = PanelId | 'challenge'
let current: TabId = 'relation'
/** Set while applying URL state, so writing back does not fight the read. */
let applying = false

// ---------------------------------------------------------------------------
// URL state.
//
// The active exhibit and the important failure modes live in the hash, so a
// presenter can link straight at "the swap, broken" and a reader who hits Back or
// refresh keeps their place. Deterministic inputs plus URL state means two people
// opening the same link see the same proof.
// ---------------------------------------------------------------------------

function readUrl(): URLSearchParams {
  return new URLSearchParams(location.hash.replace(/^#/, ''))
}

function writeUrl(push: boolean): void {
  if (applying) return
  if (current === 'challenge') {
    const url = `${location.pathname}${location.search}#challenge`
    if (push) history.pushState(null, '', url)
    else history.replaceState(null, '', url)
    return
  }
  const p = new URLSearchParams()
  p.set('e', current)
  const rel = relationState()
  if (rel.stage !== 0) p.set('stage', String(rel.stage))
  if (rel.wrongT) p.set('t', 'wrong')
  const sw = swapUiState()
  if (sw.cheat) p.set('cheat', '1')
  if (sw.skip) p.set('skip', '1')
  if (sw.cursor > 1) p.set('sc', String(sw.cursor))
  const pt = ptlcUiState()
  if (pt.corrupt) p.set('corrupt', String(pt.corrupt))
  if (pt.blind) p.set('blind', String(pt.blind))
  if (pt.cursorFromEnd > 0) p.set('hops', String(pt.cursorFromEnd))
  const ch = channelUiState()
  if (ch.close !== 'honest') p.set('close', ch.close)
  if (ch.cursor > 1) p.set('cc', String(ch.cursor))
  const br = breakUiState()
  if (br.naive) p.set('naive', '1')
  if (br.sameT) p.set('samet', '1')
  const url = `${location.pathname}${location.search}#${p.toString()}`
  if (push) history.pushState(null, '', url)
  else history.replaceState(null, '', url)
}

function applyUrl(): void {
  applying = true
  try {
    const p = readUrl()
    const e = p.get('e') as PanelId | null
    setRelationState(
      (Number(p.get('stage') ?? '0') || 0) as Stage,
      p.get('t') === 'wrong',
    )
    setSwapUiState(p.get('cheat') === '1', p.get('skip') === '1', Number(p.get('sc') ?? '1') || 1)
    setPtlcUiState(
      Number(p.get('corrupt') ?? '0') || 0,
      Number(p.get('blind') ?? '0') || 0,
      Number(p.get('hops') ?? '0') || 0,
    )
    setChannelUiState(p.get('close'), Number(p.get('cc') ?? '1') || 1)
    setBreakUiState(p.get('naive') === '1', p.get('samet') === '1')
    // Re-render anything already on screen so it reflects the restored state.
    rendered.clear()
    activate(e && PANELS.includes(e) ? e : 'relation', false, false)
  } finally {
    applying = false
  }
}

// ---------------------------------------------------------------------------

/** #challenge and the two older names of the Challenge link. */
const CHALLENGE_HASHES = ['#challenge', '#student-adversary', '#attack-challenge']

/**
 * #challenge, its two older names and shared-program links (#share=...) open the Challenge
 * tab. The older names become #challenge. The exhibits keep the state they have.
 */
function openChallengeFromUrl(): boolean {
  const hash = location.hash
  const shared = hash.startsWith('#share=')
  if (!shared && !CHALLENGE_HASHES.includes(hash)) return false
  if (!shared && hash !== '#challenge') {
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`)
  }
  applying = true
  try {
    activate('challenge', false, false)
  } finally {
    applying = false
  }
  // The panel is mounted by now, so the page has its final height before it scrolls. A shared
  // program link scrolls to #challenge by itself: the shared panel does that when it mounts.
  if (!shared) requestAnimationFrame(() => panelFor('challenge')?.scrollIntoView({ block: 'start' }))
  return true
}

/** Back, Forward and every link that changes the part of the address after the #. */
function followUrl(): void {
  if (!openChallengeFromUrl()) applyUrl()
}

/**
 * "Skip to content" changes the part of the address after the #, and the exhibits read that as
 * a new state. On the Challenge tab the content is the panel, so go there and keep the tab open.
 */
function wireSkipLink(): void {
  document.querySelector<HTMLAnchorElement>('.cl-skip-link')?.addEventListener('click', (ev) => {
    if (current !== 'challenge') return
    ev.preventDefault()
    panelFor('challenge')?.focus()
  })
}

let challengeMounted = false

/**
 * The Challenge is mounted once, the first time its tab opens, and never drawn again: a
 * student's program survives every change of tab, and Reset all too. Python itself loads
 * only on the first Run.
 */
function mountChallenge(): void {
  if (challengeMounted) return
  challengeMounted = true
  const mountPoint = document.getElementById('challenge')
  if (!mountPoint) return
  try {
    mountAdaptorGateChallenge(mountPoint)
  } catch (err) {
    console.error('the Challenge failed to mount', err)
    const message = document.createElement('p')
    message.setAttribute('role', 'alert')
    message.textContent = 'The Challenge could not be loaded. Reload this page to try again.'
    mountPoint.replaceChildren(message)
  }
}

function panelFor(id: TabId): HTMLElement | null {
  return document.getElementById(`panel-${id}`)
}

function activate(id: TabId, focusPanel: boolean, push = true): void {
  current = id
  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn'))
  for (const tab of tabs) {
    const target = tab.dataset.panel as TabId
    const selected = target === id
    tab.setAttribute('aria-selected', String(selected))
    // Tab stop follows selection so the tablist is one stop, per ARIA practice.
    if (selected) tab.removeAttribute('tabindex')
    else tab.setAttribute('tabindex', '-1')
    const panel = panelFor(target)
    if (panel) panel.hidden = !selected
  }
  const panel = panelFor(id)
  if (id === 'challenge') {
    mountChallenge()
  } else if (panel && !rendered.has(id)) {
    RENDERERS[id](panel)
    rendered.add(id)
  }
  if (panel && focusPanel) panel.focus()
  writeUrl(push)
}

function wireTabs(): void {
  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn'))
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => {
      activate(tab.dataset.panel as TabId, false)
      // A click shows the panel from its top, just under the site header (the panel's
      // scroll-margin-top). Only on a click: arrow keys keep the focused tab in view, and
      // the first load does not scroll at all.
      panelFor(tab.dataset.panel as TabId)?.scrollIntoView({ block: 'start' })
    })
    tab.addEventListener('keydown', (ev) => {
      const key = ev.key
      let next = -1
      if (key === 'ArrowRight') next = (i + 1) % tabs.length
      else if (key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length
      else if (key === 'Home') next = 0
      else if (key === 'End') next = tabs.length - 1
      else return
      ev.preventDefault()
      const target = tabs[next]
      activate(target.dataset.panel as TabId, false)
      target.focus()
    })
  })
}

function wireResetAll(): void {
  const btn = document.getElementById('btn-reset-all')
  if (!btn) return
  btn.addEventListener('click', () => {
    history.pushState(null, '', `${location.pathname}${location.search}#e=relation`)
    applyUrl()
    const panel = panelFor('relation')
    panel?.focus()
  })
}

function boot(): void {
  wireTabs()
  wireResetAll()
  wireSkipLink()
  initRelation()
  // Any exhibit changing its own state keeps the URL in step (replace, not push,
  // so stepping an exhibit does not fill the history).
  setRelationOnChange(() => writeUrl(false))
  setSwapOnChange(() => writeUrl(false))
  setPtlcOnChange(() => writeUrl(false))
  setChannelOnChange(() => writeUrl(false))
  setBreakOnChange(() => writeUrl(false))
  applyUrl()
  openChallengeFromUrl()
  window.addEventListener('popstate', followUrl)
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot)
} else {
  boot()
}
