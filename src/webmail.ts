import { analyzeMessageLocally } from './shared/local-analyzer.ts'
import { toneForSeverity } from './shared/severity.ts'
import { loadSettings } from './shared/storage.ts'
import type { ExtensionEvent, NovaSettings, ScanReport } from './shared/types.ts'

const DOT_ATTR = 'data-nova-mail-scanned'
const POPOVER_ID = 'nova-mail-popover'

type MailRowExtract = {
  key: string
  sender: string
  subject: string
  snippet: string
  isSpamFolder: boolean
  anchorEl: HTMLElement
}

void initNovaWebmailDots()

function detectSpamOrJunkView(): boolean {
  const href = window.location.href.toLowerCase()
  if (href.includes('#spam') || href.includes('/spam') || href.includes('/junkemail') || href.includes('folder=junk')) {
    return true
  }
  const title = (document.title || '').toLowerCase()
  if (/\b(spam|junk)\b/.test(title)) return true
  const banner = document.body?.innerText.slice(0, 800).toLowerCase() || ''
  return banner.includes('messages that have been in spam') || banner.includes('junk email folder')
}

async function initNovaWebmailDots(): Promise<void> {
  let settings: NovaSettings = await loadSettings()
  const reportCache = new Map<string, ScanReport>()

  const popoverHost = document.createElement('div')
  popoverHost.id = POPOVER_ID
  popoverHost.style.all = 'initial'
  popoverHost.style.position = 'fixed'
  popoverHost.style.zIndex = '2147483646'
  popoverHost.style.pointerEvents = 'none'

  const shadow = popoverHost.attachShadow({ mode: 'closed' })
  shadow.innerHTML = `
    <style>
      :host { all: initial; font-family: "Segoe UI", system-ui, sans-serif; }
      .card {
        pointer-events: auto;
        width: 310px;
        padding: 12px 14px;
        border-radius: 12px;
        border: 1px solid rgba(25, 30, 38, 0.16);
        background: rgba(250, 251, 253, 0.97);
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.24);
        color: #161b22;
        font-size: 12px;
      }
      .card[hidden] { display: none; }
      .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
      .title { font-weight: 700; font-size: 13px; }
      .dot-inline {
        width: 10px; height: 10px; border-radius: 50%; display: inline-block; margin-right: 6px;
        border: 1px solid rgba(0,0,0,0.45);
      }
      .dot-inline[data-tone="safe"] { background: #22b14c; }
      .dot-inline[data-tone="caution"] { background: #ebd015; }
      .dot-inline[data-tone="danger"] { background: #d62828; }
      .close { border: 0; background: transparent; cursor: pointer; color: #57606a; font-weight: 600; }
      .meta { margin: 6px 0; color: #4b5563; font-size: 11px; word-break: break-word; }
      .findings { margin: 6px 0 10px; padding-left: 16px; }
      .findings li + li { margin-top: 4px; }
      .deep-btn {
        width: 100%; border: 0; border-radius: 8px; padding: 7px 10px;
        background: #1f2328; color: #ffffff; font-weight: 600; font-size: 12px; cursor: pointer;
      }
      .deep-btn:hover { background: #32383f; }
    </style>
    <div class="card" hidden>
      <div class="row">
        <span class="title"><span class="dot-inline" id="m-dot"></span><span id="m-verdict">Safe</span></span>
        <button class="close" id="m-close" type="button">Close</button>
      </div>
      <div class="meta" id="m-meta"></div>
      <ul class="findings" id="m-findings"></ul>
      <button class="deep-btn" id="m-deep" type="button">Deep scan with NOVA</button>
    </div>
  `

  const card = shadow.querySelector<HTMLElement>('.card')
  const mDot = shadow.querySelector<HTMLElement>('#m-dot')
  const mVerdict = shadow.querySelector<HTMLElement>('#m-verdict')
  const mMeta = shadow.querySelector<HTMLElement>('#m-meta')
  const mFindings = shadow.querySelector<HTMLUListElement>('#m-findings')
  const mClose = shadow.querySelector<HTMLButtonElement>('#m-close')
  const mDeep = shadow.querySelector<HTMLButtonElement>('#m-deep')
  let activeEmailText = ''

  mClose?.addEventListener('click', () => {
    if (card) card.hidden = true
  })

  mDeep?.addEventListener('click', async () => {
    if (!activeEmailText) return
    if (card) card.hidden = true
    try {
      await chrome.runtime.sendMessage({ type: 'SCAN_SELECTION', text: activeEmailText, deep: true })
    } catch (error) {
      console.warn('NOVA webmail deep scan unavailable:', error)
    }
  })

  document.documentElement.append(popoverHost)

  function showEmailPopover(anchor: HTMLElement, extract: MailRowExtract, report: ScanReport): void {
    if (!card || !mDot || !mVerdict || !mMeta || !mFindings) return
    const tone = toneForSeverity(report.severity)
    mDot.dataset.tone = tone
    mVerdict.textContent = `${report.verdict} (${report.riskScore ?? 0}/100)`
    mMeta.textContent = `${extract.sender ? extract.sender + ' — ' : ''}${extract.subject}`
    mFindings.replaceChildren()

    if (report.findings.length === 0) {
      const li = document.createElement('li')
      li.textContent = 'No phishing, spam, or sender spoofing indicators detected.'
      mFindings.append(li)
    } else {
      for (const f of report.findings.slice(0, 5)) {
        const li = document.createElement('li')
        li.textContent = f.title
        mFindings.append(li)
      }
    }

    activeEmailText = `${extract.sender}\n${extract.subject}\n${extract.snippet}`.trim()
    const rect = anchor.getBoundingClientRect()
    popoverHost.style.left = `${Math.min(window.innerWidth - 326, Math.max(12, rect.left + 18))}px`
    popoverHost.style.top = `${Math.min(window.innerHeight - 260, Math.max(48, rect.top - 10))}px`
    card.hidden = false
  }

  function extractRows(): Array<{ row: HTMLElement; data: MailRowExtract }> {
    const results: Array<{ row: HTMLElement; data: MailRowExtract }> = []
    const host = window.location.hostname.toLowerCase()
    const isSpamFolder = detectSpamOrJunkView()

    if (host.includes('mail.google.com')) {
      const rows = document.querySelectorAll<HTMLElement>('tr.zA')
      rows.forEach((row) => {
        const emailEl = row.querySelector<HTMLElement>('span[email], .yP[email], .zF[email], [email]')
        const senderEmail = emailEl?.getAttribute('email') || ''
        const senderName =
          emailEl?.getAttribute('name') ||
          emailEl?.textContent?.trim() ||
          row.querySelector<HTMLElement>('.yW, .yP, .zF')?.textContent?.trim() ||
          ''
        const sender = senderEmail ? `${senderName} <${senderEmail}>` : senderName
        const subject = row.querySelector<HTMLElement>('.bog, .y6')?.textContent?.trim() || ''
        const snippet = row.querySelector<HTMLElement>('.y2')?.textContent?.trim() || ''
        const anchorEl = row.querySelector<HTMLElement>('.yW, td.yX') || row
        const key = `${isSpamFolder ? 'spam' : 'box'}|${sender}|${subject}`.slice(0, 190)
        if (sender || subject) {
          results.push({ row, data: { key, sender, subject, snippet, isSpamFolder, anchorEl } })
        }
      })
      return results
    }

    if (host.includes('outlook.')) {
      const rows = document.querySelectorAll<HTMLElement>('div[role="option"], [data-convid]')
      rows.forEach((row) => {
        const aria = row.getAttribute('aria-label') || ''
        const text = (row.innerText || aria).trim()
        if (!text) return
        const lines = text.split('\n').map((l) => l.trim()).filter(Boolean)
        const sender = lines[0] || ''
        const subject = lines[1] || aria
        const snippet = lines.slice(2).join(' ')
        const key = `${isSpamFolder ? 'spam' : 'box'}|${row.getAttribute('data-convid') || `${sender}|${subject}`}`.slice(0, 190)
        results.push({ row, data: { key, sender, subject, snippet, isSpamFolder, anchorEl: row } })
      })
      return results
    }

    if (host.includes('mail.yahoo.com') || host.includes('mail.proton.me')) {
      const selector = host.includes('yahoo')
        ? '[data-test-id="message-list-item"]'
        : '[data-testid^="message-item"]'
      const rows = document.querySelectorAll<HTMLElement>(selector)
      rows.forEach((row) => {
        const text = (row.innerText || '').trim()
        if (!text) return
        const lines = text.split('\n').map((l) => l.trim()).filter(Boolean)
        const sender = lines[0] || ''
        const subject = lines[1] || ''
        const snippet = lines.slice(2).join(' ')
        const key = `${isSpamFolder ? 'spam' : 'box'}|${sender}|${subject}`.slice(0, 190)
        results.push({ row, data: { key, sender, subject, snippet, isSpamFolder, anchorEl: row } })
      })
      return results
    }

    const demoRows = document.querySelectorAll<HTMLElement>('[data-nova-mail-row]')
    demoRows.forEach((row) => {
      const sender = row.dataset.sender || ''
      const subject = row.dataset.subject || ''
      const snippet = row.dataset.snippet || row.innerText || ''
      const rowSpam = row.dataset.spam === 'true' || isSpamFolder
      const anchorEl = row.querySelector<HTMLElement>('[data-nova-mail-anchor]') || row
      const key = `${rowSpam ? 'spam' : 'box'}|${sender}|${subject}`.slice(0, 190)
      if (key) results.push({ row, data: { key, sender, subject, snippet, isSpamFolder: rowSpam, anchorEl } })
    })

    return results
  }

  function colorForSeverity(severity: ScanReport['severity']): string {
    switch (severity) {
      case 'safe':
        return '#22b14c'
      case 'suspicious':
        return '#ebd015'
      case 'threat':
        return '#d62828'
      default:
        return '#8b949e'
    }
  }

  function scanInboxRows(): void {
    if (!settings.webmailDots) {
      document.querySelectorAll('.nova-mail-dot').forEach((el) => el.remove())
      document.querySelectorAll(`[${DOT_ATTR}]`).forEach((el) => el.removeAttribute(DOT_ATTR))
      return
    }

    for (const { row, data } of extractRows()) {
      if (row.getAttribute(DOT_ATTR) === data.key && row.querySelector('.nova-mail-dot')) {
        continue
      }

      row.querySelectorAll('.nova-mail-dot').forEach((old) => old.remove())

      let report = reportCache.get(data.key)
      if (!report) {
        report = analyzeMessageLocally(`${data.subject}\n${data.snippet}`, {
          senderText: data.sender,
          source: 'email',
          isSpamFolder: data.isSpamFolder,
          settings,
        })
        reportCache.set(data.key, report)
      }

      const dot = document.createElement('button')
      dot.type = 'button'
      dot.className = 'nova-mail-dot'
      dot.dataset.severity = report.severity
      dot.title = `NOVA: ${report.verdict} (${report.riskScore ?? 0}/100) — Click for details`
      dot.setAttribute('aria-label', `NOVA email safety: ${report.verdict}`)
      dot.style.cssText = [
        'display:inline-flex',
        'align-items:center',
        'justify-content:center',
        'width:11px',
        'height:11px',
        'min-width:11px',
        'padding:0',
        'margin:0 8px 0 4px',
        'border-radius:50%',
        'border:1.5px solid rgba(15,23,42,0.55)',
        `background:${colorForSeverity(report.severity)}`,
        'cursor:pointer',
        'vertical-align:middle',
        'flex-shrink:0',
        `box-shadow:0 0 6px ${colorForSeverity(report.severity)}80`,
      ].join(';')

      const capturedReport = report
      dot.addEventListener('click', (event) => {
        event.preventDefault()
        event.stopPropagation()
        showEmailPopover(dot, data, capturedReport)
      })

      data.anchorEl.prepend(dot)
      row.setAttribute(DOT_ATTR, data.key)
    }
  }

  let scheduled = false
  const scheduleScan = (): void => {
    if (scheduled) return
    scheduled = true
    window.requestAnimationFrame(() => {
      scheduled = false
      scanInboxRows()
    })
  }

  const observer = new MutationObserver(scheduleScan)
  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true })
  }

  window.addEventListener('hashchange', () => {
    reportCache.clear()
    scheduleScan()
  })

  if (typeof chrome !== 'undefined' && chrome.runtime?.id && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message: unknown) => {
      if (typeof message !== 'object' || message === null || !('type' in message)) return
      const event = message as ExtensionEvent
      if (event.type === 'SETTINGS_UPDATED') {
        settings = event.settings
        reportCache.clear()
        scheduleScan()
      }
    })
  }

  scanInboxRows()
}
