// DOM actions must identify an actual obstructing UI, never ordinary page text.
export function isVisible(el: Element): boolean {
  const view = el.ownerDocument.defaultView
  if (!view || el.closest('[hidden], [aria-hidden="true"]')) return false
  const style = view.getComputedStyle(el)
  return style.display !== 'none' && style.visibility !== 'hidden' && el.getClientRects().length > 0
}

const WALL_TEXT = /(?:disable|turn off|deactivate|pause)\s+(?:your\s+)?(?:ad\s*block(?:er)?|adblocker|ublock)|(?:ad\s*block(?:er)?|ublock)\s+(?:has been\s+)?detected|(?:please\s+)?(?:allow|enable)\s+ads\s+to\s+(?:continue|proceed|access)/i

export function isAdblockWall(el: HTMLElement): boolean {
  if (el.closest('#nova-risk-indicator, main, article, pre, code, .markdown-body, [role="main"]') &&
      !el.matches('dialog, [role="dialog"], [aria-modal="true"]')) return false
  if (el.matches('html, body, main, article, header, footer, nav, pre, code, [role="main"]')) return false
  if (!isVisible(el)) return false
  const text = (el.innerText || el.textContent || '').trim()
  if (text.length > 1600 || !WALL_TEXT.test(text)) return false
  const view = el.ownerDocument.defaultView!
  const style = view.getComputedStyle(el)
  const rect = el.getBoundingClientRect()
  const dialog = el.matches('dialog[open], [role="dialog"], [aria-modal="true"]')
  const floating = style.position === 'fixed' || (style.position === 'absolute' && Number(style.zIndex) >= 100)
  return (dialog || floating) && rect.width >= 220 && rect.height >= 80
}

// Closing an X is not rejection. Only explicit deny/necessary-only actions qualify.
const CMP_REJECT_SELECTORS = [
  '#onetrust-reject-all-handler', '#CybotCookiebotDialogBodyButtonDecline',
  '#didomi-notice-disagree-button', '[data-testid="uc-deny-all-button"]',
  '.osano-cm-denyAll', '.cmplz-deny', '.klaro .cm-btn-decline',
  '#tarteaucitronAllDenied2', '#tarteaucitronAllDenied', '.iubenda-cs-reject-btn',
  '.cky-btn-reject', '[data-cc="deny"]', '[data-cookiefirst-action="reject"]',
  '.cc-deny',
].join(', ')
const REJECT_TEXT = /^(?:reject(?: all)?(?: cookies)?|decline(?: all)?|deny(?: all)?|refuse(?: all)?|only necessary|necessary only|use necessary cookies only|accept only necessary(?: cookies)?|disagree|continue without accepting|tout refuser|refuser(?: tout)?|continuer sans accepter|nur notwendige(?: cookies)?|alle ablehnen|ablehnen|rechazar(?: todo| todas)?|solo necesarias|rifiuta(?: tutti)?|alle weigeren|recusar(?: todos)?|رفض الكل|رفض الجميع)$/i
const COOKIE_CONTEXT = /\b(?:cookies?|tracking technologies|consent preferences|consentement|confidentialité|datenschutz|privacidad|gdpr)\b|ملفات تعريف الارتباط/i
const COOKIE_BANNER = '[id*="cookie" i], [class*="cookie" i], [id*="consent" i], [class*="consent" i], [aria-label*="cookie" i], [role="dialog"], dialog'

export function findCookieRejectButtons(root: Document | ShadowRoot): HTMLElement[] {
  const found = new Set<HTMLElement>()
  for (const el of root.querySelectorAll<HTMLElement>(CMP_REJECT_SELECTORS)) {
    if (el.matches('button, a, [role="button"], input[type="button"]') &&
        isVisible(el) && !el.matches(':disabled, [aria-disabled="true"]')) found.add(el)
  }
  for (const el of root.querySelectorAll<HTMLElement>('button, [role="button"], a')) {
    if (el.closest('pre, code, #nova-risk-indicator') || !isVisible(el) || el.matches(':disabled, [aria-disabled="true"]')) continue
    const label = ((el.innerText || el.textContent || '').trim() || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim()
    if (!REJECT_TEXT.test(label)) continue
    const banner = el.closest(COOKIE_BANNER)
    if (!banner || banner.matches('html, body, main, article')) continue
    const text = (banner.textContent || '').slice(0, 5000)
    if (!COOKIE_CONTEXT.test(text)) continue
    found.add(el)
  }
  return [...found]
}

export function observeCookieConsent(doc: Document): () => void {
  const view = doc.defaultView!
  const handled = new WeakSet<Element>()
  const roots = new Set<Document | ShadowRoot>([doc])
  let timer: number | undefined
  const schedule = (): void => {
    if (timer !== undefined) return
    timer = view.setTimeout(() => {
      timer = undefined
      for (const root of roots) {
        // Common shadow-DOM CMP hosts. Closed roots cannot be inspected.
        for (const host of root.querySelectorAll('#usercentrics-root, #cmpbox, #didomi-host, [id*="cookie" i], [id*="consent" i]')) {
          if (host.shadowRoot && !roots.has(host.shadowRoot)) {
            roots.add(host.shadowRoot)
            observer.observe(host.shadowRoot, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'aria-hidden', 'class'] })
          }
        }
        for (const button of findCookieRejectButtons(root)) {
          if (handled.has(button)) continue
          handled.add(button)
          button.click()
        }
      }
    }, 400)
  }
  const observer = new view.MutationObserver(schedule)
  observer.observe(doc, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden', 'aria-hidden', 'class'] })
  schedule()
  return () => {
    observer.disconnect()
    view.clearTimeout(timer)
    roots.clear()
  }
}

export function getScamActionContext(doc: Document): { scamActionContext: boolean; walletSecretInput: boolean } {
  let scamActionContext = false
  let walletSecretInput = false
  for (const el of doc.querySelectorAll<HTMLElement>('button, a[href], input, textarea, [role="button"]')) {
    if (el.closest('pre, code, article, footer, nav, header, .markdown-body, #nova-risk-indicator') || !isVisible(el)) continue
    const text = [el.textContent, el.getAttribute('aria-label'), el.getAttribute('placeholder'), el.getAttribute('name')].filter(Boolean).join(' ')
    if (el.matches('input:not([type="hidden"]), textarea') && /\b(?:seed|recovery phrase|private.?key|mnemonic|12.word|24.word)\b/i.test(text)) walletSecretInput = true
    if (el.matches('a[href^="tel:"]') || /\b(?:verify.*(?:robot|human)|(?:copy|paste).*(?:command|powershell)|(?:download|install).*(?:update|security patch))\b/i.test(text)) scamActionContext = true
  }
  for (const el of doc.querySelectorAll<HTMLElement>('dialog[open], [role="dialog"], [aria-modal="true"]')) {
    if (isVisible(el) && el.querySelector('button, a, input, [role="button"]')) scamActionContext = true
  }
  return { scamActionContext, walletSecretInput }
}
