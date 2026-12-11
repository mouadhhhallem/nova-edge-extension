import type { ExtensionEvent, ScanReply, ScanReport, Severity } from './shared/types.ts'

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
  const event = value as { type?: unknown; report?: unknown; error?: unknown }
  return (
    (event.type === 'SHOW_REPORT' && isReport(event.report)) ||
    (event.type === 'SHOW_ERROR' && typeof event.error === 'string')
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
host.style.inset = 'auto 18px 18px auto'
host.style.zIndex = '2147483647'

const shadow = host.attachShadow({ mode: 'closed' })
shadow.innerHTML = `
  <style>
    :host { all: initial; color-scheme: light; font-family: system-ui, sans-serif; }
    .wrap { display: grid; justify-items: end; gap: 8px; }
    .pill {
      display: flex; align-items: center; gap: 8px; min-height: 38px; padding: 5px 12px;
      border: 1px solid rgba(30, 35, 40, .18); border-radius: 999px;
      background: rgba(245, 246, 248, .68); box-shadow: 0 3px 14px rgba(0, 0, 0, .2);
      backdrop-filter: blur(12px); color: #20242a; cursor: pointer;
    }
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
`

const button = shadow.querySelector<HTMLButtonElement>('.pill')
const label = shadow.querySelector<HTMLElement>('.label')
const details = shadow.querySelector<HTMLElement>('.details')
const status = shadow.querySelector<HTMLElement>('.status')
const summary = shadow.querySelector<HTMLElement>('.summary')
const findings = shadow.querySelector<HTMLUListElement>('.findings')
const closeButton = shadow.querySelector<HTMLButtonElement>('.close')
const dots = [...shadow.querySelectorAll<HTMLElement>('.dot')]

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

  for (const finding of report.findings.slice(0, 4)) {
    const item = document.createElement('li')
    item.textContent = finding.title
    findings.append(item)
  }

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

chrome.runtime.onMessage.addListener((message: unknown) => {
  if (!isEvent(message)) return
  if (message.type === 'SHOW_REPORT') renderReport(message.report)
  else renderError(message.error)
})

closeButton?.addEventListener('click', () => {
  if (details) details.hidden = true
  button?.focus()
})

document.documentElement.append(host)
