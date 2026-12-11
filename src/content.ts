import type {
  ExtensionEvent,
  LinkPreflightReply,
  ImageScanResult,
  ScanReply,
  ScanReport,
  Severity,
} from './shared/types.ts'

const HOST_ID = 'nova-risk-indicator'

function isSeverity(value: unknown): value is Severity {
  return value === 'safe' || value === 'suspicious' || value === 'threat' || value === 'unknown'
}

function isReport(value: unknown): value is ScanReport {
  if (typeof value !== 'object' || value === null) return false
  const report = value as { severity?: unknown; verdict?: unknown; summary?: unknown; findings?: unknown }
  return (
    isSeverity(report.severity) &&
    typeof report.verdict === 'string' &&
    typeof report.summary === 'string' &&
    Array.isArray(report.findings)
  )
}

function isScanReply(value: unknown): value is ScanReply {
  if (typeof value !== 'object' || value === null || !('ok' in value)) return false
  const reply = value as { ok?: unknown; report?: unknown; error?: unknown; warning?: unknown }
  if (reply.ok === false) return typeof reply.error === 'string'
  return (
    reply.ok === true &&
    isReport(reply.report) &&
    (reply.warning === undefined || typeof reply.warning === 'string')
  )
}

function isEvent(value: unknown): value is ExtensionEvent {
  if (typeof value !== 'object' || value === null || !('type' in value)) return false
  const event = value as { type?: unknown; report?: unknown; result?: unknown; error?: unknown }
  return (
    (event.type === 'SHOW_REPORT' && isReport(event.report)) ||
    (event.type === 'SHOW_IMAGE_RESULT' && isImageScanResult(event.result)) ||
    (event.type === 'SHOW_ERROR' && typeof event.error === 'string')
  )
}

function isImageScanResult(value: unknown): value is ImageScanResult {
  if (typeof value !== 'object' || value === null) return false
  const result = value as { verdict?: unknown; aiScore?: unknown }
  return (
    (result.verdict === 'likely-ai' || result.verdict === 'likely-real' || result.verdict === 'inconclusive') &&
    typeof result.aiScore === 'number' &&
    Number.isFinite(result.aiScore) &&
    result.aiScore >= 0 &&
    result.aiScore <= 1
  )
}

function severityLabel(severity: Severity): string {
  switch (severity) {
    case 'safe':
      return 'No known threat detected'
    case 'suspicious':
      return 'Caution'
    case 'threat':
      return 'High-confidence threat'
    case 'unknown':
      return 'Not scanned or incomplete'
  }
}

const host = document.createElement('div')
host.id = HOST_ID
host.style.all = 'initial'
host.style.position = 'fixed'
host.style.inset = '0'
host.style.zIndex = '2147483647'
host.style.pointerEvents = 'none'

const shadow = host.attachShadow({ mode: 'closed' })
shadow.innerHTML = `
  <style>
    :host { all: initial; color-scheme: light; font-family: system-ui, sans-serif; }
    .wrap { position: fixed; right: 18px; bottom: 18px; display: grid; justify-items: end; gap: 8px; pointer-events: none; }
    .pill, .details { pointer-events: auto; }
    .pill {
      display: flex; align-items: center; gap: 8px; min-height: 38px; padding: 5px 12px;
      border: 1px solid rgba(30, 35, 40, .18); border-radius: 999px;
      background: rgba(245, 246, 248, .68); box-shadow: 0 3px 14px rgba(0, 0, 0, .2);
      backdrop-filter: blur(12px); color: #20242a; cursor: pointer;
    }
    .pill[data-pass-through="true"] { opacity: .28; }
    .dots { display: flex; gap: 6px; }
    .dot {
      width: 12px; height: 12px; border: 1px solid rgba(0, 0, 0, .38);
      border-radius: 50%; background: #fff;
    }
    .dot[data-active="true"][data-tone="safe"] { background: #20a45b; }
    .dot[data-active="true"][data-tone="caution"] { background: #f0cf18; }
    .dot[data-active="true"][data-tone="danger"] { background: #d8292f; }
    .dot[data-active="true"][data-tone="unknown"] { background: #8b929b; }
    .label { font-size: 12px; font-weight: 650; }
    .details {
      box-sizing: border-box; width: min(340px, calc(100vw - 32px)); padding: 14px;
      border: 1px solid rgba(30, 35, 40, .18); border-radius: 14px;
      background: rgba(250, 250, 251, .96); box-shadow: 0 8px 26px rgba(0, 0, 0, .22);
      color: #20242a; font-size: 13px;
    }
    .details-title { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .close {
      padding: 2px 6px; border: 0; border-radius: 6px; background: transparent;
      color: #4b535d; cursor: pointer; font: inherit;
    }
    .details[hidden] { display: none; }
    .summary { margin: 8px 0; line-height: 1.45; }
    .findings { margin: 8px 0 0; padding-left: 18px; }
    .findings li + li { margin-top: 6px; }
    .error { color: #8b1e25; }
    .blocker {
      position: fixed; inset: 0; display: grid; place-items: center; padding: 20px;
      background: rgba(15, 20, 28, .76); pointer-events: auto;
    }
    .blocker[hidden] { display: none; }
    .block-card {
      box-sizing: border-box; width: min(460px, 100%); padding: 22px;
      border: 1px solid #e6b7b7; border-radius: 16px;
      background: #fff; box-shadow: 0 16px 48px rgba(0, 0, 0, .34);
      color: #20242a; font-size: 14px;
    }
    .block-card h2 { margin: 0; color: #9c2026; font-size: 20px; }
    .block-card[data-tone="caution"] h2 { color: #8a5a00; }
    .block-card p { line-height: 1.5; }
    .block-card .destination { overflow-wrap: anywhere; color: #555d67; font-size: 12px; }
    .actions { display: grid; gap: 8px; }
    .actions button { width: 100%; padding: 10px 12px; border: 0; border-radius: 9px; cursor: pointer; font: inherit; font-weight: 650; }
    .actions button[hidden] { display: none; }
    .stay { background: #20242a; color: white; }
    .continue { background: #fff3d4; color: #5e4000; }
    .allow { background: #e6f0ff; color: #174e8c; }
    .report { background: #f0f1f3; color: #303741; }
    .report-result { margin-top: 6px; padding: 8px 10px; border: 0; border-radius: 8px; cursor: pointer; font: inherit; font-weight: 650; }
    .privacy-note { margin: 8px 0 0; color: #59616c; font-size: 11px; }
    button:focus-visible { outline: 3px solid #1667c9; outline-offset: 3px; }
    @media (prefers-reduced-motion: no-preference) {
      .pill { transition: transform 120ms ease, box-shadow 120ms ease; }
      .pill:hover { transform: translateY(-1px); }
    }
  </style>
  <div class="wrap">
    <section class="details" hidden aria-live="polite">
      <div class="details-title">
        <strong class="status">NOVA — Not scanned</strong>
        <button class="close" type="button" aria-label="Close NOVA scan details">Close</button>
      </div>
      <p class="summary">Scan the current page address or selected text on demand.</p>
      <button class="report report-result" type="button" hidden>Report this result as incorrect</button>
      <p class="privacy-note page-privacy-note" hidden>Only this site's origin and finding titles are prefilled. Review the report draft before submitting.</p>
      <ul class="findings"></ul>
    </section>
    <button class="pill" type="button" aria-label="NOVA status: not scanned. Scan this page.">
      <span class="dots" aria-hidden="true">
        <span class="dot" data-tone="safe"></span>
        <span class="dot" data-tone="caution"></span>
        <span class="dot" data-tone="danger"></span>
      </span>
      <span class="label">NOVA · Scan page</span>
    </button>
  </div>
  <section class="blocker" hidden role="alertdialog" aria-modal="true" aria-labelledby="block-title">
    <div class="block-card" data-tone="danger">
      <h2 class="block-title" id="block-title">Navigation stopped by NOVA</h2>
      <p class="block-message"></p>
      <p class="destination"></p>
      <div class="actions">
        <button class="continue" type="button" hidden>Continue to this page once</button>
        <button class="allow" type="button" hidden>Allow this URL on this device</button>
        <button class="report" type="button" hidden>Report a wrong verdict</button>
        <button class="stay" type="button">Stay on this page</button>
      </div>
      <p class="privacy-note block-privacy-note" hidden>Reporting opens a draft. Only the site origin and finding titles are prefilled; review them before submitting.</p>
    </div>
  </section>
`

const button = shadow.querySelector<HTMLButtonElement>('.pill')
const label = shadow.querySelector<HTMLElement>('.label')
const details = shadow.querySelector<HTMLElement>('.details')
const status = shadow.querySelector<HTMLElement>('.status')
const summary = shadow.querySelector<HTMLElement>('.summary')
const findings = shadow.querySelector<HTMLUListElement>('.findings')
const closeButton = shadow.querySelector<HTMLButtonElement>('.close')
const dots = [...shadow.querySelectorAll<HTMLElement>('.dot')]
const blocker = shadow.querySelector<HTMLElement>('.blocker')
const blockMessage = shadow.querySelector<HTMLElement>('.block-message')
const blockDestination = shadow.querySelector<HTMLElement>('.destination')
const blockTitle = shadow.querySelector<HTMLElement>('.block-title')
const blockCard = shadow.querySelector<HTMLElement>('.block-card')
const continueButton = shadow.querySelector<HTMLButtonElement>('.continue')
const allowButton = shadow.querySelector<HTMLButtonElement>('.allow')
const reportButton = shadow.querySelector<HTMLButtonElement>('.report')
const pageReportButton = shadow.querySelector<HTMLButtonElement>('.report-result')
const pagePrivacyNote = shadow.querySelector<HTMLElement>('.page-privacy-note')
const privacyNote = shadow.querySelector<HTMLElement>('.block-privacy-note')
const stayButton = shadow.querySelector<HTMLButtonElement>('.stay')
const pendingNavigations = new Set<string>()
const approvedForms = new WeakSet<HTMLFormElement>()

type PromptAction = (newTab: Window | null) => void
type NavigationPromptOptions = {
  report?: ScanReport
  tone?: 'danger' | 'caution'
  allowLocally?: boolean
  canContinue?: boolean
  openInNewTab?: boolean
  onAllow?: PromptAction
  onContinue?: PromptAction
}

let pendingDestination: URL | null = null
let pendingReport: ScanReport | undefined
let pendingOpensNewTab = false
let pendingAllowAction: PromptAction | undefined
let pendingContinueAction: PromptAction | undefined
let currentPageReport: ScanReport | undefined
let currentPageDestination: URL | null = null

function isLinkPreflightReply(value: unknown): value is LinkPreflightReply {
  if (typeof value !== 'object' || value === null || !('ok' in value)) return false
  const reply = value as {
    ok?: unknown
    report?: unknown
    blocked?: unknown
    needsConfirmation?: unknown
    warning?: unknown
    locallyAllowed?: unknown
    error?: unknown
  }
  if (reply.ok === false) return typeof reply.error === 'string'
  if (reply.ok !== true) return false
  if (reply.locallyAllowed === true) return true
  return (
    isReport(reply.report) &&
    typeof reply.blocked === 'boolean' &&
    typeof reply.needsConfirmation === 'boolean' &&
    (reply.warning === undefined || typeof reply.warning === 'string')
  )
}

function showNavigationBlock(
  destination: URL,
  message: string,
  options: NavigationPromptOptions = {},
): void {
  if (!blocker || !blockMessage || !blockDestination) return
  pendingDestination = destination
  pendingReport = options.report
  pendingOpensNewTab = options.openInNewTab === true
  pendingAllowAction = options.allowLocally
    ? options.onAllow || ((newTab) => navigateTo(destination, newTab))
    : undefined
  pendingContinueAction = options.canContinue
    ? options.onContinue || ((newTab) => navigateTo(destination, newTab))
    : undefined

  if (blockCard) blockCard.dataset.tone = options.tone || 'danger'
  if (blockTitle) {
    blockTitle.textContent = options.tone === 'caution' ? 'NOVA needs your confirmation' : 'Navigation stopped by NOVA'
  }
  blockMessage.textContent = message
  blockDestination.textContent = destination.origin
  if (continueButton) continueButton.hidden = !pendingContinueAction
  if (allowButton) allowButton.hidden = !pendingAllowAction
  if (reportButton) reportButton.hidden = !pendingReport
  if (privacyNote) privacyNote.hidden = !pendingReport
  blocker.hidden = false
  stayButton?.focus()
}

function navigateTo(destination: URL, newTab: Window | null): void {
  blocker && (blocker.hidden = true)
  if (newTab) newTab.location.replace(destination.href)
  else window.location.assign(destination.href)
}

function openPromptTab(): Window | null | undefined {
  if (!pendingOpensNewTab) return null
  const newTab = window.open('about:blank', '_blank')
  if (!newTab) {
    if (blockMessage) blockMessage.textContent = 'The browser prevented NOVA from opening the destination in a new tab.'
    return undefined
  }
  newTab.opener = null
  return newTab
}

function closeNavigationPrompt(): void {
  if (blocker) blocker.hidden = true
  pendingDestination = null
  pendingReport = undefined
  pendingAllowAction = undefined
  pendingContinueAction = undefined
  pendingOpensNewTab = false
}

function openReportDraft(destination: URL, report: ScanReport): void {
  const issue = new URL('https://github.com/mouadhhhallem/nova/issues/new')
  issue.searchParams.set('title', `Possible incorrect NOVA verdict on ${destination.origin}`)
  issue.searchParams.set(
    'body',
    [
      'NOVA incorrect-verdict report',
      '',
      `Site origin: ${destination.origin}`,
      `NOVA severity: ${report.severity}`,
      `NOVA verdict: ${report.verdict}`,
      'Finding titles:',
      ...report.findings.slice(0, 5).map((finding) => `- ${finding.title}`),
      '',
      'Please add any extra context only after removing private information.',
    ].join('\n'),
  )
  const issueWindow = window.open('about:blank', '_blank')
  if (issueWindow) {
    issueWindow.opener = null
    issueWindow.location.replace(issue.href)
  }
  if (!issueWindow) {
    const note = 'The browser blocked the report draft. Allow pop-ups for this page and try again.'
    if (blockMessage && !blocker?.hidden) blockMessage.textContent = note
    else if (summary) summary.textContent += ` ${note}`
  }
}

function reportWrongVerdict(): void {
  if (pendingDestination && pendingReport) openReportDraft(pendingDestination, pendingReport)
}

function navigationError(error: unknown): string {
  const detail = error instanceof Error ? error.message : 'NOVA could not verify this destination.'
  return `NOVA could not verify this destination. It has not been labelled malicious. ${detail}`
}

async function preflightNavigation(destination: URL, newTab: Window | null): Promise<void> {
  if (pendingNavigations.has(destination.href)) {
    newTab?.close()
    return
  }
  pendingNavigations.add(destination.href)
  try {
    const rawReply: unknown = await chrome.runtime.sendMessage({
      type: 'PREFLIGHT_LINK',
      url: destination.href,
    })
    if (!isLinkPreflightReply(rawReply)) {
      throw new Error('NOVA returned an invalid link-check response.')
    }
    if (!rawReply.ok) throw new Error(rawReply.error)

    if ('locallyAllowed' in rawReply && rawReply.locallyAllowed) {
      if (newTab) newTab.location.replace(destination.href)
      else window.location.assign(destination.href)
      return
    }
    if (!('report' in rawReply)) throw new Error('NOVA returned an incomplete link-check response.')
    const linkReply = rawReply

    if (linkReply.blocked || linkReply.needsConfirmation) {
      newTab?.close()
      showNavigationBlock(
        destination,
        linkReply.blocked
          ? `NOVA found a high-confidence threat (${severityLabel(linkReply.report.severity)}) and stopped this destination before navigation.`
          : `NOVA found uncertain signals (${severityLabel(linkReply.report.severity)}). It has not been labelled malicious; choose whether to continue this time.`,
        {
          report: linkReply.report,
          tone: linkReply.blocked ? 'danger' : 'caution',
          allowLocally: true,
          canContinue: linkReply.needsConfirmation,
          openInNewTab: Boolean(newTab),
        },
      )
      if (linkReply.warning && blockMessage) blockMessage.textContent += ` ${linkReply.warning}`
      return
    }

    if (newTab) newTab.location.replace(destination.href)
    else window.location.assign(destination.href)
  } catch (error) {
    newTab?.close()
    showNavigationBlock(destination, navigationError(error), {
      tone: 'caution',
      allowLocally: true,
      canContinue: true,
      openInNewTab: Boolean(newTab),
    })
  } finally {
    pendingNavigations.delete(destination.href)
  }
}

function interceptLinkNavigation(event: MouseEvent): void {
  if (event.defaultPrevented) return
  const anchor = event.composedPath().find((node): node is HTMLAnchorElement => node instanceof HTMLAnchorElement)
  if (!anchor || anchor.hasAttribute('download')) return
  if (event.type === 'click' && event.button !== 0) return
  if (event.type === 'auxclick' && event.button !== 1) return

  let destination: URL
  try {
    destination = new URL(anchor.href)
  } catch {
    return
  }
  if (!['http:', 'https:'].includes(destination.protocol) || destination.href === window.location.href) return

  event.preventDefault()
  event.stopPropagation()
  event.stopImmediatePropagation()

  const openNewTab =
    anchor.target.toLowerCase() === '_blank' ||
    event.button === 1 ||
    event.ctrlKey ||
    event.metaKey ||
    event.shiftKey
  const newTab = openNewTab ? window.open('about:blank', '_blank') : null
  if (openNewTab && !newTab) {
    showNavigationBlock(destination, 'The browser prevented NOVA from creating a temporary tab for a safe pre-check, so the destination was not opened.')
    return
  }
  if (newTab) newTab.opener = null
  void preflightNavigation(destination, newTab)
}

async function preflightForm(
  form: HTMLFormElement,
  submitter: HTMLElement | null,
  destination: URL,
): Promise<void> {
  if (pendingNavigations.has(destination.href)) return
  pendingNavigations.add(destination.href)
  try {
    const rawReply: unknown = await chrome.runtime.sendMessage({
      type: 'PREFLIGHT_LINK',
      url: destination.href,
    })
    if (!isLinkPreflightReply(rawReply)) {
      throw new Error('NOVA returned an invalid form-destination check.')
    }
    if (!rawReply.ok) throw new Error(rawReply.error)

    if ('locallyAllowed' in rawReply && rawReply.locallyAllowed) {
      resumeFormSubmission(form, submitter, destination)
      return
    }
    if (!('report' in rawReply)) throw new Error('NOVA returned an incomplete form-destination check.')
    const linkReply = rawReply

    if (linkReply.blocked || linkReply.needsConfirmation) {
      showNavigationBlock(
        destination,
        linkReply.blocked
          ? `NOVA found a high-confidence threat (${severityLabel(linkReply.report.severity)}). The form was not submitted.`
          : `NOVA found uncertain signals (${severityLabel(linkReply.report.severity)}). The form was paused until you decide.`,
        {
          report: linkReply.report,
          tone: linkReply.blocked ? 'danger' : 'caution',
          allowLocally: true,
          canContinue: linkReply.needsConfirmation,
          onAllow: () => resumeFormSubmission(form, submitter, destination),
          onContinue: () => resumeFormSubmission(form, submitter, destination),
        },
      )
      if (linkReply.warning && blockMessage) blockMessage.textContent += ` ${linkReply.warning}`
      return
    }

    resumeFormSubmission(form, submitter, destination)
  } catch (error) {
    showNavigationBlock(destination, navigationError(error), {
      tone: 'caution',
      allowLocally: true,
      canContinue: true,
      onAllow: () => resumeFormSubmission(form, submitter, destination),
      onContinue: () => resumeFormSubmission(form, submitter, destination),
    })
  } finally {
    pendingNavigations.delete(destination.href)
  }
}

function resumeFormSubmission(
  form: HTMLFormElement,
  submitter: HTMLElement | null,
  destination: URL,
): void {
  approvedForms.add(form)
  try {
    if (submitter) form.requestSubmit(submitter)
    else form.requestSubmit()
  } catch (error) {
    approvedForms.delete(form)
    showNavigationBlock(destination, navigationError(error), { tone: 'caution' })
  }
}

function interceptFormSubmission(event: SubmitEvent): void {
  const form = event.target
  if (!(form instanceof HTMLFormElement)) return
  if (approvedForms.has(form)) {
    approvedForms.delete(form)
    return
  }
  if (form.target && form.target.toLowerCase() !== '_self') {
    event.preventDefault()
    event.stopPropagation()
    event.stopImmediatePropagation()
    let destination: URL
    try {
      destination = new URL(form.action)
    } catch {
      destination = new URL(window.location.href)
    }
    showNavigationBlock(destination, 'NOVA cannot safely pre-check a form that targets another window, so it was not submitted.')
    return
  }

  let destination: URL
  try {
    destination = new URL(form.action)
  } catch {
    return
  }
  if (!['http:', 'https:'].includes(destination.protocol) || destination.origin === window.location.origin) return

  event.preventDefault()
  event.stopPropagation()
  event.stopImmediatePropagation()
  const submitter =
    event.submitter instanceof HTMLButtonElement || event.submitter instanceof HTMLInputElement
      ? event.submitter
      : null
  void preflightForm(form, submitter, destination)
}

window.addEventListener('click', interceptLinkNavigation, true)
window.addEventListener('auxclick', interceptLinkNavigation, true)
window.addEventListener('submit', interceptFormSubmission, true)

type ContextMediaRect = {
  left: number
  top: number
  width: number
  height: number
  viewportWidth: number
  viewportHeight: number
  topLevel: boolean
}

let contextMediaRect: ContextMediaRect | null = null
window.addEventListener(
  'contextmenu',
  (event: MouseEvent) => {
    const media = event
      .composedPath()
      .find(
        (node): node is HTMLImageElement | HTMLVideoElement | SVGImageElement =>
          node instanceof HTMLImageElement || node instanceof HTMLVideoElement || node instanceof SVGImageElement,
      )
    if (!media) {
      contextMediaRect = null
      return
    }

    const rect = media.getBoundingClientRect()
    const left = Math.max(0, rect.left)
    const top = Math.max(0, rect.top)
    const right = Math.min(window.innerWidth, rect.right)
    const bottom = Math.min(window.innerHeight, rect.bottom)
    if (right <= left || bottom <= top) {
      contextMediaRect = null
      return
    }

    contextMediaRect = {
      left,
      top,
      width: right - left,
      height: bottom - top,
      viewportWidth: window.innerWidth,
      viewportHeight: window.innerHeight,
      topLevel: window.self === window.top,
    }
  },
  true,
)

let hoverTimer: number | undefined
let indicatorPassThrough = false
button?.addEventListener('pointerenter', () => {
  if (indicatorPassThrough) return
  if (hoverTimer !== undefined) window.clearTimeout(hoverTimer)
  hoverTimer = window.setTimeout(() => {
    hoverTimer = undefined
    indicatorPassThrough = true
    if (button) {
      button.style.pointerEvents = 'none'
      button.dataset.passThrough = 'true'
    }
  }, 1500)
})
button?.addEventListener('pointerleave', () => {
  if (hoverTimer !== undefined) {
    window.clearTimeout(hoverTimer)
    hoverTimer = undefined
  }
})
window.addEventListener(
  'pointermove',
  (event: PointerEvent) => {
    if (!indicatorPassThrough || !button) return
    const rect = button.getBoundingClientRect()
    if (event.clientX >= rect.left && event.clientX <= rect.right && event.clientY >= rect.top && event.clientY <= rect.bottom) {
      return
    }
    indicatorPassThrough = false
    button.style.pointerEvents = ''
    delete button.dataset.passThrough
  },
  true,
)

function renderReport(report: ScanReport): void {
  if (!label || !details || !status || !summary || !findings) return
  summary.classList.remove('error')
  const tone =
    report.severity === 'safe'
      ? 'safe'
      : report.severity === 'suspicious'
        ? 'caution'
        : report.severity === 'threat'
          ? 'danger'
          : 'unknown'

  dots.forEach((dot) => {
    dot.dataset.active = String(dot.dataset.tone === tone)
  })
  label.textContent = `NOVA · ${severityLabel(report.severity)}`
  button?.setAttribute('aria-label', `NOVA status: ${severityLabel(report.severity)}. Show scan details.`)
  status.textContent = `NOVA — ${severityLabel(report.severity)}`
  summary.textContent = report.summary
  findings.replaceChildren()
  currentPageReport = report
  currentPageDestination = new URL(window.location.href)
  if (pageReportButton) pageReportButton.hidden = false
  if (pagePrivacyNote) pagePrivacyNote.hidden = false

  for (const finding of report.findings.slice(0, 4)) {
    const item = document.createElement('li')
    item.textContent = finding.title
    findings.append(item)
  }

  details.hidden = false
}

function renderImageResult(result: ImageScanResult): void {
  if (!label || !details || !status || !summary || !findings) return
  const tone = result.verdict === 'likely-ai' ? 'danger' : result.verdict === 'likely-real' ? 'safe' : 'unknown'
  const verdict =
    result.verdict === 'likely-ai'
      ? 'Model leans AI-generated'
      : result.verdict === 'likely-real'
        ? 'Model leans real'
        : 'Inconclusive'
  dots.forEach((dot) => {
    dot.dataset.active = String(dot.dataset.tone === tone)
  })
  label.textContent = `NOVA · ${verdict}`
  button?.setAttribute('aria-label', `NOVA image scan: ${verdict}. Show scan details.`)
  status.textContent = `NOVA image scan — ${verdict}`
  summary.textContent = `AI score: ${Math.round(result.aiScore * 100)}%. This is an uncertain model estimate, not proof. Only the visible image or current video frame was cropped for local analysis.`
  summary.classList.remove('error')
  findings.replaceChildren()
  currentPageReport = undefined
  currentPageDestination = null
  if (pageReportButton) pageReportButton.hidden = true
  if (pagePrivacyNote) pagePrivacyNote.hidden = true
  const note = document.createElement('li')
  note.textContent = 'The scan ran locally; the video itself was not uploaded or analyzed.'
  findings.append(note)
  details.hidden = false
}

function renderError(message: string): void {
  if (!label || !details || !status || !summary || !findings) return
  dots.forEach((dot) => {
    dot.dataset.active = String(dot.dataset.tone === 'unknown')
  })
  label.textContent = 'NOVA · Scan unavailable'
  button?.setAttribute('aria-label', 'NOVA scan unavailable. Show details.')
  status.textContent = 'NOVA — Scan unavailable'
  summary.textContent = message
  summary.classList.add('error')
  findings.replaceChildren()
  currentPageReport = undefined
  currentPageDestination = null
  if (pageReportButton) pageReportButton.hidden = true
  if (pagePrivacyNote) pagePrivacyNote.hidden = true
  details.hidden = false
}

button?.addEventListener('click', async () => {
  if (!button) return
  button.disabled = true
  if (label) label.textContent = 'NOVA · Scanning…'
  try {
    const rawReply: unknown = await chrome.runtime.sendMessage({
      type: 'SCAN_PAGE',
      url: window.location.href,
    })
    if (!isScanReply(rawReply)) throw new Error('NOVA returned an invalid scan response.')
    const reply = rawReply
    if (!reply.ok) throw new Error(reply.error)
    renderReport(reply.report)
  } catch (error) {
    renderError(error instanceof Error ? error.message : 'NOVA could not complete the scan.')
  } finally {
    button.disabled = false
  }
})

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((message: unknown, _sender, sendResponse) => {
    if (typeof message === 'object' && message !== null && 'type' in message && message.type === 'GET_CONTEXT_MEDIA_RECT') {
      sendResponse(contextMediaRect)
      return
    }
    if (!isEvent(message)) return
    if (message.type === 'SHOW_REPORT') renderReport(message.report)
    else if (message.type === 'SHOW_IMAGE_RESULT') renderImageResult(message.result)
    else renderError(message.error)
  })
}

closeButton?.addEventListener('click', () => {
  if (details) details.hidden = true
  button?.focus()
})

stayButton?.addEventListener('click', () => {
  closeNavigationPrompt()
  button?.focus()
})

continueButton?.addEventListener('click', () => {
  if (!pendingContinueAction) return
  const action = pendingContinueAction
  const newTab = openPromptTab()
  if (newTab === undefined) return
  closeNavigationPrompt()
  action(newTab)
})

allowButton?.addEventListener('click', async () => {
  if (!pendingDestination || !pendingAllowAction || !allowButton) return
  const destination = pendingDestination
  const action = pendingAllowAction
  const newTab = openPromptTab()
  if (newTab === undefined) return
  allowButton.disabled = true
  try {
    const response: unknown = await chrome.runtime.sendMessage({
      type: 'ALLOW_LOCAL_LINK',
      url: destination.href,
    })
    if (typeof response !== 'object' || response === null || !('ok' in response) || response.ok !== true) {
      const error =
        typeof response === 'object' && response !== null && 'error' in response && typeof response.error === 'string'
          ? response.error
          : 'NOVA could not save the local exception.'
      throw new Error(error)
    }
    closeNavigationPrompt()
    action(newTab)
  } catch (error) {
    newTab?.close()
    if (blockMessage) blockMessage.textContent = navigationError(error)
  } finally {
    allowButton.disabled = false
  }
})

reportButton?.addEventListener('click', reportWrongVerdict)
pageReportButton?.addEventListener('click', () => {
  if (currentPageDestination && currentPageReport) {
    openReportDraft(currentPageDestination, currentPageReport)
  }
})

if (document.documentElement) document.documentElement.append(host)
else document.addEventListener('DOMContentLoaded', () => document.documentElement?.append(host), { once: true })
