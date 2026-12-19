import { analyzeMessageLocally, analyzeUrlLocally } from './shared/local-analyzer.ts'
import { toneForSeverity } from './shared/severity.ts'
import { loadSettings } from './shared/storage.ts'
import {
  extractMailboxRows,
  extractOpenEmail,
  type MailLink,
  type MailRowData,
  type OpenEmailData,
} from './shared/webmail-extract.ts'
import type { ExtensionEvent, NovaSettings, ScanReport } from './shared/types.ts'

const DOT_ATTR = 'data-nova-mail-scanned'
const POPOVER_ID = 'nova-mail-popover'
const BANNER_CLASS = 'nova-mail-banner'

type LinkScan = MailLink & {
  host: string
  report: ScanReport
}

type MailScan = {
  report: ScanReport
  links: LinkScan[]
  scope: 'preview' | 'full'
  scannedChars: number
  sourceText: string
}

type MailDisplay = {
  sender: string
  subject: string
  snippet?: string
  body?: string
  links: MailLink[]
  isSpamFolder?: boolean
}

void initNovaWebmailDots()

function scanMail(
  mail: MailDisplay,
  settings: NovaSettings,
  scope: 'preview' | 'full',
): MailScan {
  const content = scope === 'full' ? (mail.body || mail.snippet || '') : (mail.snippet || '')
  const scanText = [mail.subject, content].filter(Boolean).join('\n').trim()
  const report = analyzeMessageLocally(scanText, {
    senderText: mail.sender,
    subjectText: mail.subject,
    links: mail.links,
    source: 'email',
    isSpamFolder: Boolean(mail.isSpamFolder),
    settings,
  })

  const seen = new Set<string>()
  const links: LinkScan[] = []
  for (const link of mail.links) {
    if (seen.has(link.href)) continue
    seen.add(link.href)
    let host = ''
    try {
      host = new URL(link.href).hostname.replace(/^www\./i, '')
    } catch {
      continue
    }
    links.push({ ...link, host, report: analyzeUrlLocally(link.href, settings) })
  }
  links.sort((a, b) => (b.report.riskScore ?? 0) - (a.report.riskScore ?? 0))

  return {
    report,
    links: links.slice(0, 8),
    scope,
    scannedChars: scanText.length,
    sourceText: scope === 'full' ? mail.body || mail.snippet || '' : mail.snippet || '',
  }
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

function toneColor(tone: string): string {
  if (tone === 'safe') return '#16a34a'
  if (tone === 'caution') return '#b45309'
  if (tone === 'danger') return '#b91c1c'
  return '#6b7280'
}

async function initNovaWebmailDots(): Promise<void> {
  let settings: NovaSettings = await loadSettings()
  const scanCache = new Map<string, MailScan>()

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
        width: 332px;
        max-height: min(500px, calc(100vh - 90px));
        overflow-y: auto;
        padding: 12px 14px;
        border-radius: 12px;
        border: 1px solid rgba(25, 30, 38, 0.16);
        background: rgba(250, 251, 253, 0.98);
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.24);
        color: #161b22;
        font-size: 12px;
      }
      .card[hidden] { display: none; }
      .row { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
      .title { font-weight: 700; font-size: 13px; line-height: 1.35; }
      .dot-inline {
        width: 10px; height: 10px; border-radius: 50%; display: inline-block; margin-right: 6px;
        border: 1px solid rgba(0,0,0,0.45); vertical-align: -1px;
      }
      .dot-inline[data-tone="safe"] { background: #22b14c; }
      .dot-inline[data-tone="caution"] { background: #ebd015; }
      .dot-inline[data-tone="danger"] { background: #d62828; }
      .dot-inline[data-tone="unknown"] { background: #8b949e; }
      .close { border: 0; background: transparent; cursor: pointer; color: #57606a; font-weight: 600; font-size: 11px; padding: 2px 4px; flex-shrink: 0; }
      .meta { margin: 7px 0 2px; color: #374151; font-size: 11px; line-height: 1.45; word-break: break-word; }
      .meta strong { color: #111827; }
      .scope { margin: 5px 0 0; color: #6b7280; font-size: 10px; }
      .findings { margin: 8px 0 2px; padding-left: 16px; }
      .findings li + li { margin-top: 6px; }
      .f-title { font-weight: 600; color: #111827; }
      .f-why { display: block; color: #6b7280; font-size: 10.5px; line-height: 1.35; margin-top: 1px; }
      .links-head { margin: 9px 0 4px; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #6b7280; }
      .links { margin: 0; padding: 0; list-style: none; display: grid; gap: 4px; }
      .link-row { display: flex; align-items: baseline; gap: 6px; line-height: 1.35; }
      .link-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; position: relative; top: -1px; }
      .link-host { font-weight: 600; color: #1f2937; word-break: break-all; }
      .link-verdict { color: #6b7280; font-size: 10.5px; }
      .hint { margin: 8px 0 0; color: #6b7280; font-size: 10.5px; line-height: 1.4; }
      .deep-btn {
        width: 100%; margin-top: 10px; border: 0; border-radius: 8px; padding: 7px 10px;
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
      <div class="scope" id="m-scope"></div>
      <ul class="findings" id="m-findings"></ul>
      <div class="links-head" id="m-links-head" hidden></div>
      <ul class="links" id="m-links"></ul>
      <p class="hint" id="m-hint" hidden></p>
      <button class="deep-btn" id="m-deep" type="button">Deep scan with NOVA</button>
    </div>
  `

  const card = shadow.querySelector<HTMLElement>('.card')
  const mDot = shadow.querySelector<HTMLElement>('#m-dot')
  const mVerdict = shadow.querySelector<HTMLElement>('#m-verdict')
  const mMeta = shadow.querySelector<HTMLElement>('#m-meta')
  const mScope = shadow.querySelector<HTMLElement>('#m-scope')
  const mFindings = shadow.querySelector<HTMLUListElement>('#m-findings')
  const mLinksHead = shadow.querySelector<HTMLElement>('#m-links-head')
  const mLinks = shadow.querySelector<HTMLUListElement>('#m-links')
  const mHint = shadow.querySelector<HTMLElement>('#m-hint')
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

  function showMailPopover(anchor: HTMLElement, mail: MailDisplay, scan: MailScan): void {
    if (!card || !mDot || !mVerdict || !mMeta || !mScope || !mFindings || !mLinksHead || !mLinks || !mHint) return
    const { report } = scan
    const tone = toneForSeverity(report.severity)
    mDot.dataset.tone = tone
    mVerdict.textContent = `${report.verdict}${typeof report.riskScore === 'number' ? ` (${report.riskScore}/100)` : ''}`

    mMeta.replaceChildren()
    if (mail.sender) {
      const senderLine = document.createElement('div')
      const strong = document.createElement('strong')
      strong.textContent = 'From: '
      senderLine.append(strong, document.createTextNode(mail.sender))
      mMeta.append(senderLine)
    }
    if (mail.subject) {
      const subjectLine = document.createElement('div')
      const strong = document.createElement('strong')
      strong.textContent = 'Subject: '
      subjectLine.append(strong, document.createTextNode(mail.subject))
      mMeta.append(subjectLine)
    }

    const charLabel = scan.scannedChars.toLocaleString()
    const linkCount = mail.links.length
    mScope.textContent = scan.scope === 'full'
      ? `Full email scanned: subject + body (${charLabel} chars${linkCount ? `, ${linkCount} link${linkCount === 1 ? '' : 's'}` : ''})`
      : `Subject + preview scanned (${charLabel} chars${linkCount ? `, ${linkCount} link${linkCount === 1 ? '' : 's'}` : ''})`

    mFindings.replaceChildren()
    if (report.findings.length === 0) {
      const li = document.createElement('li')
      li.textContent = scan.scope === 'full'
        ? 'No phishing, scam, or spam indicators found in the subject, body, or links.'
        : 'No phishing, spam, or sender spoofing indicators found in this preview.'
      mFindings.append(li)
    } else {
      for (const finding of report.findings.slice(0, 6)) {
        const li = document.createElement('li')
        const title = document.createElement('span')
        title.className = 'f-title'
        title.textContent = finding.title
        const why = document.createElement('span')
        why.className = 'f-why'
        why.textContent = finding.explanation
        li.append(title, why)
        mFindings.append(li)
      }
    }

    mLinks.replaceChildren()
    mLinksHead.hidden = scan.links.length === 0
    if (scan.links.length > 0) {
      mLinksHead.textContent = `Links found (${scan.links.length})`
      for (const link of scan.links.slice(0, 5)) {
        const li = document.createElement('li')
        li.className = 'link-row'
        li.title = link.href
        const dot = document.createElement('span')
        dot.className = 'link-dot'
        dot.style.background = colorForSeverity(link.report.severity)
        const host = document.createElement('span')
        host.className = 'link-host'
        host.textContent = link.host
        const verdict = document.createElement('span')
        verdict.className = 'link-verdict'
        verdict.textContent = link.report.severity === 'safe'
          ? 'looks okay'
          : `${link.report.verdict}${typeof link.report.riskScore === 'number' ? ` (${link.report.riskScore})` : ''}`
        verdict.style.color = link.report.severity === 'safe' ? '#6b7280' : toneColor(toneForSeverity(link.report.severity))
        li.append(dot, host, verdict)
        mLinks.append(li)
      }
    }

    mHint.hidden = scan.scope === 'full'
    mHint.textContent = scan.scope === 'full' ? '' : 'Tip: open the email and NOVA scans the full body and every link automatically.'

    activeEmailText = [mail.sender, mail.subject, scan.sourceText].filter(Boolean).join('\n').trim()
    const rect = anchor.getBoundingClientRect()
    popoverHost.style.left = `${Math.min(window.innerWidth - 350, Math.max(12, rect.left + 18))}px`
    popoverHost.style.top = `${Math.min(window.innerHeight - 330, Math.max(48, rect.top - 10))}px`
    card.hidden = false
  }

  let openScanState: { key: string; data: OpenEmailData; scan: MailScan; banner: HTMLElement } | null = null
  const dismissedOpenEmails = new Set<string>()

  function removeOpenBanner(): void {
    if (openScanState?.banner) openScanState.banner.remove()
    openScanState = null
  }

  function resetDots(): void {
    document.querySelectorAll('.nova-mail-dot').forEach((el) => el.remove())
    document.querySelectorAll(`[${DOT_ATTR}]`).forEach((el) => el.removeAttribute(DOT_ATTR))
  }

  function openDeepScan(data: OpenEmailData): void {
    const text = [data.sender, data.subject, data.body].filter(Boolean).join('\n').trim()
    if (!text) return
    void chrome.runtime.sendMessage({ type: 'SCAN_SELECTION', text, deep: true }).catch((error) => {
      console.warn('NOVA webmail deep scan unavailable:', error)
    })
  }

  function createOpenBanner(data: OpenEmailData, scan: MailScan): HTMLElement {
    const { report } = scan
    const tone = toneForSeverity(report.severity)
    const accent = toneColor(tone)
    const softBackground = tone === 'danger'
      ? '#fef2f2'
      : tone === 'caution'
        ? '#fffbeb'
        : tone === 'safe'
          ? '#f0fdf4'
          : '#f8fafc'

    const banner = document.createElement('div')
    banner.className = BANNER_CLASS
    banner.setAttribute('data-nova-mail-banner', data.key)
    banner.style.cssText = [
      'display:flex',
      'align-items:center',
      'gap:8px',
      'flex-wrap:wrap',
      'margin:8px 0',
      'padding:7px 10px',
      'border-radius:10px',
      `border:1px solid ${accent}55`,
      `border-left:4px solid ${accent}`,
      `background:${softBackground}`,
      'color:#111827',
      'font:12px/1.4 "Segoe UI", system-ui, sans-serif',
      'box-sizing:border-box',
    ].join(';')

    const dot = document.createElement('span')
    dot.style.cssText = `width:10px;height:10px;border-radius:50%;flex-shrink:0;background:${colorForSeverity(report.severity)};border:1px solid rgba(0,0,0,0.35);`

    const textWrap = document.createElement('span')
    textWrap.style.cssText = 'flex:1 1 240px;min-width:0;'
    const headLine = document.createElement('span')
    headLine.style.cssText = 'display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;'
    const title = document.createElement('strong')
    title.textContent = `NOVA Mail: ${report.verdict}`
    const meta = document.createElement('span')
    const linkCount = data.links.length
    meta.textContent = ` · ${scan.scannedChars.toLocaleString()} chars scanned${linkCount ? ` · ${linkCount} link${linkCount === 1 ? '' : 's'}` : ''}`
    meta.style.cssText = 'color:#4b5563;font-size:11px;'
    headLine.append(title, meta)
    const detail = document.createElement('span')
    const topFinding = report.findings[0]?.title
    detail.textContent = topFinding
      ? `${topFinding}${report.findings.length > 1 ? ` (+${report.findings.length - 1} more)` : ''}`
      : 'subject, body, and links checked'
    detail.style.cssText = 'display:block;color:#4b5563;font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;'
    detail.title = detail.textContent
    textWrap.append(headLine, detail)

    const actions = document.createElement('span')
    actions.style.cssText = 'display:inline-flex;gap:5px;flex-shrink:0;align-items:center;'
    const buttonStyle = 'border:1px solid #cbd5e1;background:#ffffff;color:#111827;border-radius:7px;padding:4px 8px;font:600 11px "Segoe UI",system-ui,sans-serif;cursor:pointer;'
    const detailsBtn = document.createElement('button')
    detailsBtn.type = 'button'
    detailsBtn.className = 'nova-mail-banner-details'
    detailsBtn.textContent = 'Details'
    detailsBtn.style.cssText = buttonStyle
    detailsBtn.addEventListener('click', (event) => {
      event.preventDefault()
      event.stopPropagation()
      showMailPopover(detailsBtn, data, scan)
    })
    const deepBtn = document.createElement('button')
    deepBtn.type = 'button'
    deepBtn.className = 'nova-mail-banner-deep'
    deepBtn.textContent = 'Deep scan'
    deepBtn.style.cssText = `${buttonStyle}background:#1f2328;border-color:#1f2328;color:#ffffff;`
    deepBtn.addEventListener('click', (event) => {
      event.preventDefault()
      event.stopPropagation()
      openDeepScan(data)
    })
    const dismissBtn = document.createElement('button')
    dismissBtn.type = 'button'
    dismissBtn.textContent = '×'
    dismissBtn.title = 'Hide NOVA banner for this message'
    dismissBtn.setAttribute('aria-label', 'Hide NOVA mail banner')
    dismissBtn.style.cssText = 'border:0;background:transparent;color:#6b7280;font:700 15px/1 "Segoe UI",system-ui,sans-serif;cursor:pointer;padding:1px 3px;'
    dismissBtn.addEventListener('click', (event) => {
      event.preventDefault()
      event.stopPropagation()
      dismissedOpenEmails.add(data.key)
      banner.remove()
      if (openScanState?.banner === banner) openScanState = null
    })
    actions.append(detailsBtn, deepBtn, dismissBtn)

    banner.append(dot, textWrap, actions)
    return banner
  }

  function scanOpenEmail(): void {
    if (!settings.webmailDots) {
      removeOpenBanner()
      return
    }
    const open = extractOpenEmail(document, window.location.href)
    if (!open || dismissedOpenEmails.has(open.key)) {
      removeOpenBanner()
      return
    }
    if (openScanState && openScanState.key === open.key && openScanState.banner.isConnected) return

    removeOpenBanner()
    const cacheKey = `full:${open.key}`
    let scan = scanCache.get(cacheKey)
    if (!scan) {
      scan = scanMail({
        sender: open.sender,
        subject: open.subject,
        body: open.body,
        links: open.links,
        isSpamFolder: open.isSpamFolder,
      }, settings, 'full')
      scanCache.set(cacheKey, scan)
    }
    const banner = createOpenBanner(open, scan)
    if (open.bodyElement !== open.container && open.bodyElement.parentElement) {
      open.bodyElement.parentElement.insertBefore(banner, open.bodyElement)
    } else {
      open.container.prepend(banner)
    }
    openScanState = { key: open.key, data: open, scan, banner }
  }

  function scanInboxRows(): void {
    if (!settings.webmailDots) {
      resetDots()
      document.querySelectorAll(`.${BANNER_CLASS}`).forEach((el) => el.remove())
      openScanState = null
      return
    }

    for (const data of extractMailboxRows(document, window.location.href)) {
      const { row } = data
      if (row.getAttribute(DOT_ATTR) === data.key && row.querySelector('.nova-mail-dot')) continue

      row.querySelectorAll('.nova-mail-dot').forEach((old) => old.remove())

      const rowScope: 'preview' | 'full' = data.body ? 'full' : 'preview'
      const cacheKey = `${rowScope}:${data.key}`
      let scan = scanCache.get(cacheKey)
      if (!scan) {
        scan = scanMail({
          sender: data.sender,
          subject: data.subject,
          snippet: data.snippet,
          body: data.body,
          links: data.links,
          isSpamFolder: data.isSpamFolder,
        }, settings, rowScope)
        scanCache.set(cacheKey, scan)
      }
      const report = scan.report

      const dot = document.createElement('button')
      dot.type = 'button'
      dot.className = 'nova-mail-dot'
      dot.dataset.severity = report.severity
      dot.title = `NOVA scanned this message: ${report.verdict}${typeof report.riskScore === 'number' ? ` (${report.riskScore}/100)` : ''} — Click for details`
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

      const capturedScan = scan
      dot.addEventListener('click', (event) => {
        event.preventDefault()
        event.stopPropagation()
        showMailPopover(dot, data, capturedScan)
      })

      data.anchorEl.prepend(dot)
      row.setAttribute(DOT_ATTR, data.key)
    }

    scanOpenEmail()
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
    observer.observe(document.body, { childList: true, subtree: true, characterData: true })
  }

  window.addEventListener('hashchange', () => {
    scanCache.clear()
    dismissedOpenEmails.clear()
    resetDots()
    removeOpenBanner()
    scheduleScan()
  })
  window.addEventListener('popstate', () => {
    scanCache.clear()
    dismissedOpenEmails.clear()
    resetDots()
    removeOpenBanner()
    scheduleScan()
  })

  if (typeof chrome !== 'undefined' && chrome.runtime?.id && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message: unknown) => {
      if (typeof message !== 'object' || message === null || !('type' in message)) return
      const event = message as ExtensionEvent
      if (event.type === 'SETTINGS_UPDATED') {
        settings = event.settings
        scanCache.clear()
        dismissedOpenEmails.clear()
        resetDots()
        removeOpenBanner()
        scheduleScan()
      }
    })
  }

  scanInboxRows()
}
