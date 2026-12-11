import './popup.css'
import { labelForSeverity, toneForSeverity } from './shared/severity.ts'
import type { ScanReply, ScanReport } from './shared/types.ts'

const scanButton = document.querySelector<HTMLButtonElement>('#scan-page')
const statusElement = document.querySelector<HTMLElement>('#status')
const summaryElement = document.querySelector<HTMLElement>('#summary')
const findingsElement = document.querySelector<HTMLUListElement>('#findings')
const warningElement = document.querySelector<HTMLElement>('#warning')
const statusPill = document.querySelector<HTMLElement>('#status-pill')
const dots = [...document.querySelectorAll<HTMLElement>('.dot')]

function isScanReply(value: unknown): value is ScanReply {
  if (typeof value !== 'object' || value === null || !('ok' in value)) return false
  const reply = value as {
    ok?: unknown
    report?: { severity?: unknown; verdict?: unknown; summary?: unknown; findings?: unknown }
    error?: unknown
    warning?: unknown
  }
  if (reply.ok === false) return typeof reply.error === 'string'
  return (
    reply.ok === true &&
    typeof reply.report?.severity === 'string' &&
    typeof reply.report.verdict === 'string' &&
    typeof reply.report.summary === 'string' &&
    Array.isArray(reply.report.findings) &&
    (reply.warning === undefined || typeof reply.warning === 'string')
  )
}

function setTone(tone: string | null, label: string): void {
  dots.forEach((dot) => {
    dot.dataset.active = String(dot.dataset.tone === tone)
  })
  statusPill?.setAttribute('aria-label', label)
}

function renderReport(report: ScanReport): void {
  if (!statusElement || !summaryElement || !findingsElement) return
  statusElement.textContent = labelForSeverity(report.severity)
  summaryElement.textContent = report.summary
  setTone(toneForSeverity(report.severity), labelForSeverity(report.severity))
  findingsElement.replaceChildren()

  if (report.findings.length === 0) {
    const item = document.createElement('li')
    item.textContent = 'No wording or link indicators were found.'
    findingsElement.append(item)
    return
  }

  for (const finding of report.findings.slice(0, 6)) {
    const item = document.createElement('li')
    item.textContent = finding.title
    findingsElement.append(item)
  }
}

function renderError(message: string): void {
  if (!statusElement || !summaryElement || !findingsElement) return
  statusElement.textContent = 'Scan unavailable'
  summaryElement.textContent = message
  setTone('unknown', 'Scan unavailable')
  findingsElement.replaceChildren()
}

scanButton?.addEventListener('click', async () => {
  if (!scanButton || !statusElement || !summaryElement) return
  scanButton.disabled = true
  statusElement.textContent = 'Scanning…'
  summaryElement.textContent = 'NOVA is checking the current page. This can take a moment.'
  warningElement && (warningElement.hidden = true)
  setTone(null, 'Scanning')

  try {
    const rawReply: unknown = await chrome.runtime.sendMessage({ type: 'SCAN_ACTIVE_TAB' })
    if (!isScanReply(rawReply)) throw new Error('NOVA returned an invalid scan response.')
    const reply = rawReply
    if (!reply.ok) throw new Error(reply.error)
    renderReport(reply.report)
    if (reply.warning && warningElement) {
      warningElement.textContent = reply.warning
      warningElement.hidden = false
    }
  } catch (error) {
    renderError(error instanceof Error ? error.message : 'NOVA could not complete the scan.')
  } finally {
    scanButton.disabled = false
  }
})
