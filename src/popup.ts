import './popup.css'
import { labelForSeverity, toneForSeverity } from './shared/severity.ts'
import type { NovaSettings, ScanReply, ScanReport, SettingsReply } from './shared/types.ts'

const scanButton = document.querySelector<HTMLButtonElement>('#scan-page')
const trustPageButton = document.querySelector<HTMLButtonElement>('#trust-page')
const statusElement = document.querySelector<HTMLElement>('#status')
const scoreBadge = document.querySelector<HTMLElement>('#score-badge')
const summaryElement = document.querySelector<HTMLElement>('#summary')
const findingsElement = document.querySelector<HTMLUListElement>('#findings')
const warningElement = document.querySelector<HTMLElement>('#warning')
const statusPill = document.querySelector<HTMLElement>('#status-pill')
const dots = [...document.querySelectorAll<HTMLElement>('.dot')]
const msgInput = document.querySelector<HTMLTextAreaElement>('#msg-input')
const scanMsgButton = document.querySelector<HTMLButtonElement>('#scan-msg')

const optAuto = document.querySelector<HTMLInputElement>('#opt-auto')
const optMail = document.querySelector<HTMLInputElement>('#opt-mail')
const optCloud = document.querySelector<HTMLInputElement>('#opt-cloud')
const optAds = document.querySelector<HTMLInputElement>('#opt-ads')
const opt3pc = document.querySelector<HTMLInputElement>('#opt-3pc')
const optCookies = document.querySelector<HTMLInputElement>('#opt-cookies')
const openOptionsBtn = document.querySelector<HTMLButtonElement>('#open-options')
const modeButtons = [...document.querySelectorAll<HTMLButtonElement>('.mode-btn')]
const modeBadge = document.querySelector<HTMLElement>('#mode-badge')
const modeDesc = document.querySelector<HTMLElement>('#mode-desc')
const modeExtra = document.querySelector<HTMLElement>('#mode-extra')

const MODE_COPY = {
  standard: {
    badge: 'Standard',
    desc: 'Blocks ads, trackers, popups and third-party cookies; declines cookie banners.',
    extra: 'Strict adds: blocks consent scripts, social widgets, extra telemetry and strips tracking parameters (utm_*, fbclid, gclid…) from links.',
  },
  strict: {
    badge: 'Strict · stronger',
    desc: 'Blocks everything in Standard plus consent-manager scripts, social widgets, extra telemetry and tracking parameters in links.',
    extra: 'Maximum privacy. If a site or sign-in flow stops working, switch back to Standard for that browsing session.',
  },
} as const

function applyMode(strict: boolean): void {
  const copy = strict ? MODE_COPY.strict : MODE_COPY.standard
  for (const button of modeButtons) {
    const active = (button.dataset.mode === 'strict') === strict
    button.setAttribute('aria-pressed', String(active))
  }
  if (modeBadge) {
    modeBadge.textContent = copy.badge
    modeBadge.dataset.mode = strict ? 'strict' : 'standard'
  }
  if (modeDesc) modeDesc.textContent = copy.desc
  if (modeExtra) modeExtra.textContent = copy.extra
}

function applySettings(settings: NovaSettings): void {
  if (optAuto) optAuto.checked = settings.autoScanPages
  if (optMail) optMail.checked = settings.webmailDots
  if (optCloud) optCloud.checked = settings.cloudEnrichment
  if (optAds) optAds.checked = settings.adTrackerBlocking
  if (opt3pc) opt3pc.checked = settings.blockThirdPartyCookies
  if (optCookies) optCookies.checked = settings.cookieConsentControl
  applyMode(Boolean(settings.strictPrivacyMode))
}

let activePageUrl = ''

function setTone(tone: string | null, label: string): void {
  dots.forEach((dot) => {
    dot.dataset.active = String(dot.dataset.tone === tone)
  })
  statusPill?.setAttribute('aria-label', label)
}

function renderReport(report: ScanReport): void {
  if (!statusElement || !summaryElement || !findingsElement) return
  const tone = toneForSeverity(report.severity)
  statusElement.textContent =
    report.source === 'image' && report.aiImage ? report.aiImage.label : labelForSeverity(report.severity)
  if (scoreBadge) {
    scoreBadge.textContent =
      report.source === 'image' && report.aiImage
        ? `AI ${report.aiImage.aiProbability}%`
        : typeof report.riskScore === 'number'
          ? `${report.riskScore}/100`
          : report.verdict
  }
  summaryElement.textContent = report.summary
  setTone(tone, labelForSeverity(report.severity))
  findingsElement.replaceChildren()

  if (report.findings.length === 0) {
    const item = document.createElement('li')
    item.textContent = 'No threat indicators found.'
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
  if (scoreBadge) scoreBadge.textContent = '–'
  summaryElement.textContent = message
  setTone('unknown', 'Scan unavailable')
  findingsElement.replaceChildren()
}

async function initPopup(): Promise<void> {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
    if (tab?.url && (tab.url.startsWith('http://') || tab.url.startsWith('https://'))) {
      activePageUrl = tab.url
    }
    if (trustPageButton && !activePageUrl) trustPageButton.disabled = true

    const settingsReply = (await chrome.runtime.sendMessage({ type: 'GET_SETTINGS' })) as SettingsReply
    if (settingsReply?.ok) {
      applySettings(settingsReply.settings)
      document.documentElement.dataset.settingsReady = 'true'
    }

    const tabReply = (await chrome.runtime.sendMessage({ type: 'GET_TAB_REPORT' })) as ScanReply
    if (tabReply?.ok) {
      renderReport(tabReply.report)
    } else if (tabReply && !tabReply.ok) {
      renderError(tabReply.error)
    }
  } catch (error) {
    renderError(error instanceof Error ? error.message : 'NOVA could not read the active tab.')
  }
}

scanButton?.addEventListener('click', async () => {
  if (!scanButton) return
  scanButton.disabled = true
  setTone(null, 'Scanning')
  if (statusElement) statusElement.textContent = 'Scanning…'
  try {
    const reply = (await chrome.runtime.sendMessage({ type: 'SCAN_ACTIVE_TAB', force: true })) as ScanReply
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

trustPageButton?.addEventListener('click', async () => {
  if (!activePageUrl) return
  try {
    await chrome.runtime.sendMessage({ type: 'TRUST_PAGE_URL', url: activePageUrl })
    const reply = (await chrome.runtime.sendMessage({ type: 'GET_TAB_REPORT' })) as ScanReply
    if (reply.ok) renderReport(reply.report)
  } catch (error) {
    renderError(error instanceof Error ? error.message : 'NOVA could not allow this link.')
  }
})

scanMsgButton?.addEventListener('click', async () => {
  const text = msgInput?.value.trim() || ''
  if (!text) return
  if (scanMsgButton) scanMsgButton.disabled = true
  setTone(null, 'Scanning message')
  try {
    const reply = (await chrome.runtime.sendMessage({ type: 'SCAN_SELECTION', text, deep: true })) as ScanReply
    if (!reply.ok) throw new Error(reply.error)
    renderReport(reply.report)
  } catch (error) {
    renderError(error instanceof Error ? error.message : 'Could not scan message.')
  } finally {
    if (scanMsgButton) scanMsgButton.disabled = false
  }
})

async function pushSetting(patch: Partial<NovaSettings>): Promise<void> {
  try {
    const reply = (await chrome.runtime.sendMessage({ type: 'UPDATE_SETTINGS', patch })) as SettingsReply
    if (reply?.ok) applySettings(reply.settings)
  } catch (error) {
    console.warn('NOVA setting could not be saved:', error)
  }
}

for (const button of modeButtons) {
  button.addEventListener('click', async () => {
    const strict = button.dataset.mode === 'strict'
    for (const item of modeButtons) item.disabled = true
    await pushSetting({ strictPrivacyMode: strict })
    for (const item of modeButtons) item.disabled = false
  })
}
optAuto?.addEventListener('change', () => void pushSetting({ autoScanPages: optAuto.checked }))
optMail?.addEventListener('change', () => void pushSetting({ webmailDots: optMail.checked }))
optCloud?.addEventListener('change', () => void pushSetting({ cloudEnrichment: optCloud.checked }))
optAds?.addEventListener('change', () => void pushSetting({ adTrackerBlocking: optAds.checked }))
opt3pc?.addEventListener('change', () => void pushSetting({ blockThirdPartyCookies: opt3pc.checked }))
optCookies?.addEventListener('change', () => void pushSetting({ cookieConsentControl: optCookies.checked }))
openOptionsBtn?.addEventListener('click', () => {
  try {
    void chrome.runtime.openOptionsPage()
  } catch (error) {
    console.warn('NOVA options page could not be opened:', error)
  }
})

void initPopup()
