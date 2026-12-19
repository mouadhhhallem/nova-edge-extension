export type MailProvider = 'gmail' | 'outlook' | 'yahoo' | 'proton' | 'demo' | 'other'

export type MailLink = {
  href: string
  text: string
}

export type MailRowData = {
  key: string
  provider: MailProvider
  sender: string
  senderName: string
  senderEmail: string
  subject: string
  snippet: string
  body: string
  links: MailLink[]
  isSpamFolder: boolean
  anchorEl: HTMLElement
  row: HTMLElement
}

export type OpenEmailData = {
  key: string
  provider: MailProvider
  sender: string
  senderName: string
  senderEmail: string
  subject: string
  body: string
  links: MailLink[]
  isSpamFolder: boolean
  container: HTMLElement
  bodyElement: HTMLElement
}

const EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i
const MAX_BODY_CHARS = 24_000
const MAX_LINKS = 30
const MAIL_ROW_SELECTOR =
  'tr.zA, [role="option"], [data-convid], [data-test-id="message-list-item"], [data-testid^="message-item"]'

function firstOutsideRows(doc: Document, selectors: ReadonlyArray<string>): HTMLElement | null {
  for (const selector of selectors) {
    for (const el of doc.querySelectorAll<HTMLElement>(selector)) {
      if (!el.closest(MAIL_ROW_SELECTOR) && !el.closest('.nova-mail-banner, [data-nova-mail-banner]')) return el
    }
  }
  return null
}

export function providerForHost(hostname: string): MailProvider {
  const host = hostname.toLowerCase()
  if (host === 'mail.google.com') return 'gmail'
  if (host.includes('outlook.')) return 'outlook'
  if (host.includes('mail.yahoo.com')) return 'yahoo'
  if (host.includes('mail.proton.me')) return 'proton'
  if (host === 'localhost' || host === '127.0.0.1') return 'demo'
  return 'other'
}

export function hashText(value: string): string {
  let hash = 5381
  for (let i = 0; i < value.length; i++) {
    hash = ((hash << 5) + hash + value.charCodeAt(i)) | 0
  }
  return `${(hash >>> 0).toString(36)}${value.length.toString(36)}`
}

function mailKey(provider: MailProvider, spam: boolean, sender: string, subject: string, content: string): string {
  return `${spam ? 'spam' : 'box'}|${provider}|${hashText(`${sender}\n${subject}\n${content}`)}`
}

function textOf(el: Element | null | undefined): string {
  if (!el) return ''
  const raw = (el as HTMLElement).innerText ?? el.textContent ?? ''
  return raw.replace(/\r/g, '').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim()
}

function oneLine(value: string): string {
  return value.replace(/\s+/g, ' ').trim()
}

function splitSender(raw: string): { sender: string; name: string; email: string } {
  const value = oneLine(raw)
  const email = value.match(EMAIL_RE)?.[0] ?? ''
  if (!email) return { sender: value, name: value, email: '' }
  const withoutEmail = value
    .replace(email, '')
    .replace(/[<>()"']/g, ' ')
    .replace(/\s+/g, ' ')
    .replace(/^[\s,;-]+|[\s,;-]+$/g, '')
    .trim()
  const name = withoutEmail || email
  return { sender: withoutEmail ? `${withoutEmail} <${email}>` : email, name, email }
}

function collectLinks(root: Document | Element, baseHref: string): MailLink[] {
  const links: MailLink[] = []
  const seen = new Set<string>()
  for (const anchor of root.querySelectorAll<HTMLAnchorElement>('a[href]')) {
    const raw = anchor.getAttribute('href') || ''
    if (!raw || /^(?:javascript|mailto|tel|data):/i.test(raw) || raw.startsWith('#')) continue
    let href = ''
    try {
      const parsed = new URL(raw, baseHref)
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue
      href = parsed.href
    } catch {
      continue
    }
    const text = oneLine((anchor.innerText || anchor.textContent || anchor.getAttribute('aria-label') || anchor.getAttribute('title') || '').trim()).slice(0, 160)
    const key = `${href}|${text}`
    if (seen.has(key)) continue
    seen.add(key)
    links.push({ href, text })
    if (links.length >= MAX_LINKS) break
  }
  return links
}

export function detectSpamOrJunkView(doc: Document, href = doc.defaultView?.location.href || ''): boolean {
  const url = href.toLowerCase()
  if (url.includes('#spam') || url.includes('/spam') || url.includes('/junkemail') || url.includes('folder=junk')) {
    return true
  }
  const title = (doc.title || '').toLowerCase()
  if (/\b(spam|junk)\b/.test(title)) return true
  const banner = textOf(doc.body).slice(0, 1200).toLowerCase()
  return banner.includes('messages that have been in spam') || banner.includes('junk email folder')
}

function bodyFromDemoOpen(container: HTMLElement): string {
  const explicit = container.querySelector<HTMLElement>('[data-nova-mail-body]')
  if (explicit) return textOf(explicit)
  const clone = container.cloneNode(true) as HTMLElement
  clone.querySelectorAll('.nova-mail-banner, [data-nova-mail-banner], script, style').forEach((el) => el.remove())
  return textOf(clone)
}

function rowData(
  provider: MailProvider,
  row: HTMLElement,
  anchorEl: HTMLElement,
  rawSender: string,
  subject: string,
  snippet: string,
  body: string,
  isSpamFolder: boolean,
  links: MailLink[],
): MailRowData | null {
  const parsed = splitSender(rawSender)
  const cleanSubject = oneLine(subject)
  const cleanSnippet = oneLine(snippet)
  if (!parsed.sender && !cleanSubject) return null
  const content = `${cleanSnippet}\n${body}`.trim()
  return {
    key: mailKey(provider, isSpamFolder, parsed.sender, cleanSubject, content),
    provider,
    sender: parsed.sender,
    senderName: parsed.name,
    senderEmail: parsed.email,
    subject: cleanSubject,
    snippet: cleanSnippet,
    body: body.slice(0, MAX_BODY_CHARS),
    links,
    isSpamFolder,
    anchorEl,
    row,
  }
}

function extractDemoRows(doc: Document, href: string, isSpamFolder: boolean): MailRowData[] {
  const results: MailRowData[] = []
  for (const row of doc.querySelectorAll<HTMLElement>('[data-nova-mail-row]')) {
    const bodyEl = row.querySelector<HTMLElement>('[data-nova-mail-body]')
    const explicitBody = row.dataset.body ?? (bodyEl ? textOf(bodyEl) : '')
    const body = explicitBody.trim()
    const sender = row.dataset.sender || row.dataset.senderEmail || ''
    const subject = row.dataset.subject || row.querySelector<HTMLElement>('[data-nova-mail-subject]')?.textContent || ''
    const snippet = row.dataset.snippet || row.querySelector<HTMLElement>('[data-nova-mail-snippet]')?.textContent || ''
    const anchorEl = row.querySelector<HTMLElement>('[data-nova-mail-anchor]') || row
    const rowSpam = row.dataset.spam === 'true' || isSpamFolder
    const links = collectLinks(bodyEl || row, href)
    const data = rowData('demo', row, anchorEl, sender, subject, snippet, body, rowSpam, links)
    if (data) results.push(data)
  }
  return results
}

function extractGmailRows(doc: Document, isSpamFolder: boolean): MailRowData[] {
  const results: MailRowData[] = []
  for (const row of doc.querySelectorAll<HTMLElement>('tr.zA')) {
    const emailEl = row.querySelector<HTMLElement>('span[email], .yP[email], .zF[email], [email]')
    const senderEmail = emailEl?.getAttribute('email') || ''
    const senderName =
      emailEl?.getAttribute('name') ||
      oneLine(textOf(emailEl)) ||
      oneLine(textOf(row.querySelector<HTMLElement>('.yW, .yP, .zF')))
    const rawSender = senderEmail
      ? senderName && senderName !== senderEmail
        ? `${senderName} <${senderEmail}>`
        : senderEmail
      : senderName
    const subject =
      oneLine(textOf(row.querySelector<HTMLElement>('.bog'))) ||
      oneLine(textOf(row.querySelector<HTMLElement>('.y6')))
    const snippet = oneLine(textOf(row.querySelector<HTMLElement>('.y2')))
    const anchorEl = row.querySelector<HTMLElement>('.yW, td.yX') || row
    const data = rowData('gmail', row, anchorEl, rawSender, subject, snippet, '', isSpamFolder, [])
    if (data) results.push(data)
  }
  return results
}

function extractOutlookRows(doc: Document, isSpamFolder: boolean): MailRowData[] {
  const results: MailRowData[] = []
  const primary = [...doc.querySelectorAll<HTMLElement>('[role="option"]')]
  const rows = primary.length > 0 ? primary : [...doc.querySelectorAll<HTMLElement>('[data-convid]')]
  for (const row of rows) {
    const aria = row.getAttribute('aria-label') || ''
    const text = textOf(row) || oneLine(aria)
    if (!text) continue
    const lines = text.split('\n').map((line) => line.trim()).filter(Boolean)
    let sender = lines[0] || ''
    let subject = lines[1] || aria
    let snippet = lines.slice(2).join(' ')
    if (lines.length === 1 && aria) {
      const parts = aria.split(',').map((part) => part.trim()).filter(Boolean)
      if (parts.length >= 2) {
        sender = parts[0]!
        subject = parts[1]!
        snippet = parts.slice(2).join(', ')
      }
    }
    const data = rowData('outlook', row, row, sender, subject, snippet, '', isSpamFolder, [])
    if (data) results.push(data)
  }
  return results
}

function extractYahooProtonRows(doc: Document, provider: 'yahoo' | 'proton', isSpamFolder: boolean): MailRowData[] {
  const results: MailRowData[] = []
  const selector = provider === 'yahoo'
    ? '[data-test-id="message-list-item"]'
    : '[data-testid^="message-item"]'
  for (const row of doc.querySelectorAll<HTMLElement>(selector)) {
    if (row.parentElement?.closest(selector)) continue
    const lines = textOf(row).split('\n').map((line) => line.trim()).filter(Boolean)
    const sender =
      oneLine(textOf(row.querySelector<HTMLElement>('[data-testid="sender"], [data-test-id="sender"], [data-test-id="message-sender"]'))) ||
      lines[0] || ''
    const subject =
      oneLine(textOf(row.querySelector<HTMLElement>('[data-testid="subject"], [data-test-id="subject"], [data-test-id="message-subject"]'))) ||
      lines[1] || ''
    const snippet =
      oneLine(textOf(row.querySelector<HTMLElement>('[data-testid="snippet"], [data-test-id="snippet"], [data-testid="message-snippet"]'))) ||
      lines.slice(2).join(' ')
    const data = rowData(provider, row, row, sender, subject, snippet, '', isSpamFolder, [])
    if (data) results.push(data)
  }
  return results
}

export function extractMailboxRows(doc: Document, href = doc.defaultView?.location.href || ''): MailRowData[] {
  const host = (() => {
    try {
      return new URL(href).hostname
    } catch {
      return ''
    }
  })()
  const provider = providerForHost(host)
  const isSpamFolder = detectSpamOrJunkView(doc, href)
  if (provider === 'demo') return extractDemoRows(doc, href, isSpamFolder)
  if (provider === 'gmail') return extractGmailRows(doc, isSpamFolder)
  if (provider === 'outlook') return extractOutlookRows(doc, isSpamFolder)
  if (provider === 'yahoo' || provider === 'proton') return extractYahooProtonRows(doc, provider, isSpamFolder)
  const demo = extractDemoRows(doc, href, isSpamFolder)
  return demo
}

function extractDemoOpen(doc: Document, href: string, isSpamFolder: boolean): OpenEmailData | null {
  const container = doc.querySelector<HTMLElement>('[data-nova-mail-open]')
  if (!container) return null
  const senderRaw = container.dataset.sender || container.querySelector<HTMLElement>('[data-nova-mail-sender]')?.textContent || ''
  const parsed = splitSender(senderRaw)
  if (container.dataset.senderEmail && !parsed.email) {
    parsed.email = container.dataset.senderEmail
    parsed.sender = parsed.name === container.dataset.senderEmail ? parsed.email : `${parsed.name} <${parsed.email}>`
  }
  const subject = oneLine(
    container.dataset.subject ||
    textOf(container.querySelector<HTMLElement>('[data-nova-mail-subject]')) ||
    '',
  )
  const bodyElement = container.querySelector<HTMLElement>('[data-nova-mail-body]') || container
  const body = (container.dataset.body || bodyFromDemoOpen(container)).replace(/\r/g, '').trim().slice(0, MAX_BODY_CHARS)
  const links = collectLinks(bodyElement, href)
  const rowSpam = container.dataset.spam === 'true' || isSpamFolder
  if (!parsed.sender && !subject && !body) return null
  return {
    key: mailKey('demo', rowSpam, parsed.sender, subject, body),
    provider: 'demo',
    sender: parsed.sender,
    senderName: parsed.name,
    senderEmail: parsed.email,
    subject,
    body,
    links,
    isSpamFolder: rowSpam,
    container,
    bodyElement,
  }
}

function extractGmailOpen(doc: Document, href: string, isSpamFolder: boolean): OpenEmailData | null {
  const bodies = [...doc.querySelectorAll<HTMLElement>('div.a3s')].filter(
    (el) => !el.closest('.nova-mail-banner, [data-nova-mail-banner]') && !(el.parentElement?.closest('tr.zA')),
  )
  const bodyElement = bodies.find((el) => textOf(el).length > 0 || el.querySelector('a[href]')) ?? bodies[0]
  if (!bodyElement) return null
  const body = bodies.map((el) => textOf(el)).filter(Boolean).join('\n\n').slice(0, MAX_BODY_CHARS)
  const senderEl = [...doc.querySelectorAll<HTMLElement>('span.gD[email], .gD[email], .gD')].find(
    (el) => !el.closest('.nova-mail-banner, [data-nova-mail-banner]'),
  )
  const senderEmail = senderEl?.getAttribute('email') || ''
  const senderName = senderEl?.getAttribute('name') || oneLine(textOf(senderEl))
  const rawSender = senderEmail && senderName && senderName !== senderEmail
    ? `${senderName} <${senderEmail}>`
    : senderEmail || senderName
  const parsed = splitSender(rawSender)
  const subject = oneLine(
    textOf(doc.querySelector<HTMLElement>('h2.hP')) ||
    doc.title.replace(/\s*[-–]\s*Gmail.*$/i, ''),
  )
  const links = collectLinks(bodyElement, href)
  if (!subject && !body) return null
  return {
    key: mailKey('gmail', isSpamFolder, parsed.sender, subject, body),
    provider: 'gmail',
    sender: parsed.sender,
    senderName: parsed.name,
    senderEmail: parsed.email,
    subject,
    body,
    links,
    isSpamFolder,
    container: bodyElement.parentElement || bodyElement,
    bodyElement,
  }
}

function extractOutlookOpen(doc: Document, href: string, isSpamFolder: boolean): OpenEmailData | null {
  const candidates = [
    ...doc.querySelectorAll<HTMLElement>('[data-testid="message-body"], .allowTextSelection, [role="document"]'),
  ].filter(
    (el) =>
      !el.closest('[role="option"], .nova-mail-banner, [data-nova-mail-banner], #nova-risk-indicator') &&
      (textOf(el).length > 0 || el.querySelector('a[href]')),
  )
  const bodyElement = candidates[0]
  if (!bodyElement) return null
  const body = textOf(bodyElement).slice(0, MAX_BODY_CHARS)
  const senderEl = doc.querySelector<HTMLElement>(
    '[data-testid="message-sender"], [data-testid="sender"], [data-testid="message-header-sender"], ' +
    '[data-app-section="ReadingPane"] [class*="sender" i]',
  )
  let rawSender = ''
  if (senderEl) {
    const title = senderEl.getAttribute('title') || ''
    rawSender = oneLine(
      EMAIL_RE.test(title) ? title : textOf(senderEl) || senderEl.getAttribute('aria-label') || '',
    )
  }
  const parsed = splitSender(rawSender)
  const subject = oneLine(
    textOf(doc.querySelector<HTMLElement>(
      '[data-testid="message-subject"], [data-testid="subject"], [data-app-section="ReadingPane"] [role="heading"], ' +
      '[data-testid="message-header"] h1, [data-testid="message-header"] h2',
    )),
  )
  const links = collectLinks(bodyElement, href)
  if (!subject && !body) return null
  return {
    key: mailKey('outlook', isSpamFolder, parsed.sender, subject, body),
    provider: 'outlook',
    sender: parsed.sender,
    senderName: parsed.name,
    senderEmail: parsed.email,
    subject,
    body,
    links,
    isSpamFolder,
    container: bodyElement.parentElement || bodyElement,
    bodyElement,
  }
}

function extractYahooOpen(doc: Document, href: string, isSpamFolder: boolean): OpenEmailData | null {
  const bodyElement = doc.querySelector<HTMLElement>(
    '[data-test-id="message-view-body"], [data-test-id="message-body"], .message-view-body-content',
  )
  if (!bodyElement) return null
  const body = textOf(bodyElement).slice(0, MAX_BODY_CHARS)
  const parsed = splitSender(
    textOf(firstOutsideRows(doc, ['[data-test-id="message-from"]', '[data-test-id="sender"]'])),
  )
  const subject = oneLine(
    textOf(firstOutsideRows(doc, ['[data-test-id="message-subject"]', '[data-test-id="subject"]'])),
  )
  const links = collectLinks(bodyElement, href)
  if (!subject && !body) return null
  return {
    key: mailKey('yahoo', isSpamFolder, parsed.sender, subject, body),
    provider: 'yahoo',
    sender: parsed.sender,
    senderName: parsed.name,
    senderEmail: parsed.email,
    subject,
    body,
    links,
    isSpamFolder,
    container: bodyElement.parentElement || bodyElement,
    bodyElement,
  }
}

function extractProtonOpen(doc: Document, href: string, isSpamFolder: boolean): OpenEmailData | null {
  const frame = doc.querySelector<HTMLIFrameElement>(
    'iframe[data-testid="content-frame"], iframe.message-content, iframe[title*="email" i], iframe[title*="message" i]',
  )
  const content = doc.querySelector<HTMLElement>('[data-testid="message-body"], .message-content, .proton-message-content')
  const bodyElement = content || frame
  if (!bodyElement) return null
  let body = ''
  let links: MailLink[] = []
  if (frame) {
    try {
      const frameDoc = frame.contentDocument
      if (frameDoc?.body) {
        body = textOf(frameDoc.body).slice(0, MAX_BODY_CHARS)
        links = collectLinks(frameDoc, href)
      }
    } catch {
      // Cross-origin or sandboxed message frame.
    }
  }
  if (!body && content) {
    body = textOf(content).slice(0, MAX_BODY_CHARS)
    links = collectLinks(content, href)
  }
  const parsed = splitSender(
    textOf(
      firstOutsideRows(doc, [
        '[data-testid="message-header-sender-address"]',
        '[data-testid="sender-address"]',
        '[data-testid="message-sender"]',
      ]),
    ),
  )
  const subject = oneLine(
    textOf(
      firstOutsideRows(doc, ['[data-testid="message-header-subject"]', '[data-testid="subject"]']),
    ),
  )
  if (!subject && !body) return null
  return {
    key: mailKey('proton', isSpamFolder, parsed.sender, subject, body),
    provider: 'proton',
    sender: parsed.sender,
    senderName: parsed.name,
    senderEmail: parsed.email,
    subject,
    body,
    links,
    isSpamFolder,
    container: bodyElement.parentElement || bodyElement,
    bodyElement,
  }
}

export function extractOpenEmail(doc: Document, href = doc.defaultView?.location.href || ''): OpenEmailData | null {
  const host = (() => {
    try {
      return new URL(href).hostname
    } catch {
      return ''
    }
  })()
  const provider = providerForHost(host)
  const isSpamFolder = detectSpamOrJunkView(doc, href)
  if (provider === 'demo') return extractDemoOpen(doc, href, isSpamFolder) ?? extractOpenByFallback(doc, href, isSpamFolder)
  const demo = extractDemoOpen(doc, href, isSpamFolder)
  if (demo) return demo
  if (provider === 'gmail') return extractGmailOpen(doc, href, isSpamFolder)
  if (provider === 'outlook') return extractOutlookOpen(doc, href, isSpamFolder)
  if (provider === 'yahoo') return extractYahooOpen(doc, href, isSpamFolder)
  if (provider === 'proton') return extractProtonOpen(doc, href, isSpamFolder)
  return extractOpenByFallback(doc, href, isSpamFolder)
}

function extractOpenByFallback(doc: Document, href: string, isSpamFolder: boolean): OpenEmailData | null {
  const bodyElement = doc.querySelector<HTMLElement>('[data-testid="message-body"], [data-testid="message-view-body"]')
  if (!bodyElement) return null
  const body = textOf(bodyElement).slice(0, MAX_BODY_CHARS)
  const links = collectLinks(bodyElement, href)
  const parsed = splitSender(textOf(doc.querySelector<HTMLElement>('[data-testid="sender"], [data-test-id="message-from"]')))
  const subject = oneLine(textOf(doc.querySelector<HTMLElement>('[data-testid="subject"], [data-test-id="subject"]')))
  return {
    key: mailKey('other', isSpamFolder, parsed.sender, subject, body),
    provider: 'other',
    sender: parsed.sender,
    senderName: parsed.name,
    senderEmail: parsed.email,
    subject,
    body,
    links,
    isSpamFolder,
    container: bodyElement.parentElement || bodyElement,
    bodyElement,
  }
}
