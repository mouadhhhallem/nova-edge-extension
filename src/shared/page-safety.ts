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
// CMP-specific selectors are trusted directly; generic text matching also
// requires cookie context (or a known consent-manager iframe) below.
const CMP_REJECT_SELECTORS = [
  // OneTrust
  '#onetrust-reject-all-handler', '#onetrust-pc-sdk .ot-pc-refuse-all-handler',
  'button.ot-pc-refuse-all-handler',
  // Cookiebot
  '#CybotCookiebotDialogBodyButtonDecline',
  '#CybotCookiebotDialogBodyLevelButtonLevelOptinDeclineAll',
  // Didomi
  '#didomi-notice-disagree-button', '[data-testid="disagree-button"]',
  '.didomi-continue-without-agreeing',
  // Usercentrics
  '[data-testid="uc-deny-all-button"]', '[data-testid="uc-deny-all"]',
  // TrustArc
  '#truste-consent-required', '.truste-consent-required',
  // Osano
  '.osano-cm-denyAll', '.osano-cm-deny',
  // Google Funding Choices
  '.fc-cta-do-not-consent', '.fc-button.fc-cta-do-not-consent',
  // Sourcepoint
  '[id^="sp_message_container"] button[title="Reject"]',
  '[id^="sp_message_container"] button[title="Reject All"]',
  '.sp-message-container button[title="Reject"]',
  '.sp-message-container button[title="Reject All"]',
  '.sp_choice_type_REJECT', '.sp_choice_type_REJECT_ALL',
  // Other consent managers
  '.cmplz-deny', '.klaro .cm-btn-decline', '#tarteaucitronAllDenied2', '#tarteaucitronAllDenied',
  '.iubenda-cs-reject-btn', '.cky-btn-reject', '[data-cc="deny"]',
  '[data-cookiefirst-action="reject"]', '.cc-deny',
].join(', ')
const CMP_MANAGE_SELECTORS = [
  '#onetrust-pc-btn-handler',
  '#CybotCookiebotDialogBodyLevelButtonCustomize',
  '#didomi-notice-learn-more-button', '[data-testid="learn-more-link"]',
  '.didomi-learn-more-button',
  '[data-testid="uc-customize-button"]', '[data-testid="uc-manage-button"]',
  '.osano-cm-manage', '.fc-cta-manage-options', '.fc-cta-ManageOptions',
  '#truste-show-consent', '#truste-consent-button',
].join(', ')
const CMP_SAVE_SELECTORS = [
  '#onetrust-pc-sdk .save-preference-btn-handler',
  '.save-preference-btn-handler',
  '#CybotCookiebotDialogBodyButtonAccept',
  '#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowSelection',
  '[data-testid="uc-save-button"]',
  '.osano-cm-save',
  '#truste-consent-submit',
  '.sp_choice_type_SAVE_AND_EXIT',
].join(', ')
const CMP_SCOPES = [
  '#onetrust-banner-sdk', '#onetrust-pc-sdk', '#CybotCookiebotDialog',
  '#didomi-host', '#didomi-popup', '#usercentrics-root',
  '#truste-consent-track', '#truste-consent-content',
  '.osano-cm-window', '.osano-cm-dialog',
  '.fc-consent-root', '.fc-dialog-container',
  'qc-cmp2-container', '#qc-cmp2-container', '[id^="sp_message_container"]', '.sp-message-container',
  '#cmpbox', '.cmplz-cookiebanner', '.cky-consent-container',
  '.iubenda-cs-container', '#tarteaucitronRoot', '.klaro',
].join(', ')
// First-party consent-manager frames get their own observer via consent-frames.ts.
const CMP_FRAME_HOST_RE =
  /(?:^|\.)(?:cookiebot\.com|onetrust\.com|cookielaw\.org|didomi\.io|usercentrics\.(?:eu|com)|privacy-mgmt\.com|sourcepoint\.com|sp-prod\.net|trustarc\.com|osano\.com|privacy-center\.org|fundingchoicesmessages\.google\.com|consensu\.org|quantcast\.com|iubenda\.com|cookieyes\.com|cookieinformation\.com|complianz\.nl)$/i
const REJECT_TEXT = /^(?:reject(?: all)?(?: cookies| tracking| tracking technologies)?|decline(?: all)?(?: cookies)?|deny(?: all)?(?: cookies)?|refuse(?: all)?(?: cookies| tracking)?|disagree(?: to all)?(?: cookies)?|do not (?:accept|consent)(?: to)?(?: all)?(?: cookies)?|only (?:strictly )?necessary(?: cookies)?|necessary only|use (?:only )?(?:strictly )?necessary(?: cookies)?(?: only)?|accept (?:only )?(?:strictly )?necessary(?: cookies)?(?: only)?|required(?: cookies)? only|essential(?: cookies)? only|only essential(?: cookies)?|accept essential(?: cookies)?(?: only)?|strictly necessary(?: cookies)?(?: only)?|allow (?:only )?essential(?: cookies)?(?: only)?|continue without (?:accepting|consent|agreeing)|tout refuser|refuser(?: tout)?|tout rejeter|rejeter(?: tout)?|continuer sans accepter|nur notwendige(?: cookies)?|nur essenzielle?(?: cookies)?|alle ablehnen|ablehnen|rechazar(?: todo| todas)?(?: las cookies)?|solo necesarias|sólo necesarias|utilizar solo las necesarias|solo las necesarias|rifiuta(?: tutti)?|solo necessari|solo i necessari|alle weigeren|weigeren|alleen noodzakelijk(?:e cookies)?|recusar(?: todos)?|apenas necessários|رفض الكل|رفض الجميع|رفض|أرفض الكل)$/i
const COOKIE_CONTEXT = /\b(?:cookies?|tracking technologies|consent preferences|consentement|confidentialité|datenschutz|privacidad|gdpr)\b|ملفات تعريف الارتباط/i
const COOKIE_BANNER = '[id*="cookie" i], [class*="cookie" i], [id*="consent" i], [class*="consent" i], [aria-label*="cookie" i], [role="dialog"], dialog'
const MANAGE_TEXT = /^(?:manage(?: (?:cookies|preferences|choices|consent|options|settings))?|cookie (?:settings|options|preferences)|privacy settings|more options|options|settings|customi[sz]e(?: cookies| choices| settings| preferences)?|preferences|paramétrer|personnaliser|gérer (?:mes choix|les cookies)|einstellungen|configurar|configuración|opzioni|instellingen|إدارة التفضيلات|إعدادات الكوكيز)$/i
const SAVE_TEXT = /^(?:save(?: (?:my )?(?:preferences|choices|settings|selection|consent))?|confirm(?: (?:my )?(?:choices|selection|preferences|settings))?|allow (?:all )?selection|allow selected|save (?:&|and) (?:exit|close)|submit (?:preferences|choices|selection)|apply(?: choices)?|enregistrer(?: (?:mes )?(?:choix|préférences))?|enregistrer et quitter|confirmer(?: (?:mes )?choix)?|auswahl (?:speichern|bestätigen|erlauben)|auswahl bestätigen|guardar(?: (?:preferencias|selección))?|حفظ التفضيلات)$/i
const OPTIONAL_PURPOSE = /\b(?:analytics|analytical|anal[ií]tic\w*|estad[ií]stic\w*|statistics|statistical|statistik|statistic\w*|marketing|advertis\w*|publicit\w*|pubblicit\w*|personali[sz]\w*|personnalis\w*|personalizaci[oó]n|functional|performance|targeting|mesure|measurement|profiling|remarketing|conversion|experiment|preferences|preferencias|préférences)\b|الإعلانات|التحليلات/i
const REQUIRED_PURPOSE = /\b(?:strictly necessary|necessary|essential|required|always (?:on|active)|nécessaires?|obligatoires?|notwendig|estrictamente necesarias?|necesarias?|necessari[ao]?)\b/i

function rootDocument(root: Document | ShadowRoot): Document {
  return root.nodeType === 9 ? (root as Document) : (root.ownerDocument ?? (root as unknown as Document))
}

function isCmpFrame(root: Document | ShadowRoot): boolean {
  try {
    const location = rootDocument(root).defaultView?.location
    return Boolean(location && CMP_FRAME_HOST_RE.test(location.hostname))
  } catch {
    return false
  }
}

function shadowHost(el: HTMLElement): HTMLElement | null {
  const root = el.getRootNode() as (ShadowRoot & { host?: HTMLElement }) | Document
  return root && 'host' in root && root.host ? root.host : null
}

function cookieContext(el: HTMLElement): boolean {
  if (el.closest(CMP_SCOPES)) return true
  const host = shadowHost(el)
  if (host && (host.matches(CMP_SCOPES) || host.closest(CMP_SCOPES) || /(?:cookie|consent|usercentrics|didomi|onetrust|osano|cmp2)/i.test(`${host.id} ${host.className}`))) {
    return true
  }
  if (isCmpFrame(el.ownerDocument)) return true
  const banner = el.closest(COOKIE_BANNER)
  return Boolean(banner && !banner.matches('html, body, main, article') && COOKIE_CONTEXT.test((banner.textContent || '').slice(0, 8000)))
}

function isClickableControl(el: HTMLElement): boolean {
  return el.matches('button, a, [role="button"], input[type="button"]') &&
    isVisible(el) && !el.matches(':disabled, [aria-disabled="true"]') && !el.closest('#nova-risk-indicator')
}

export function findCookiePreferenceButtons(root: Document | ShadowRoot, mode: 'manage' | 'save'): HTMLElement[] {
  const pattern = mode === 'manage' ? MANAGE_TEXT : SAVE_TEXT
  const adapterSelectors = mode === 'manage' ? CMP_MANAGE_SELECTORS : CMP_SAVE_SELECTORS
  const found = new Set<HTMLElement>()
  for (const el of root.querySelectorAll<HTMLElement>(adapterSelectors)) {
    if (isClickableControl(el)) found.add(el)
  }
  for (const el of root.querySelectorAll<HTMLElement>('button, a, [role="button"], input[type="button"]')) {
    if (found.has(el) || !isClickableControl(el) || !cookieContext(el)) continue
    const label = (el.innerText || el.textContent || el.getAttribute('aria-label') || el.getAttribute('value') || '').replace(/\s+/g, ' ').trim()
    if (pattern.test(label)) found.add(el)
  }
  return [...found]
}

export function findCookieOptOutControls(root: Document | ShadowRoot): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>('input[type="checkbox"]:checked, [role="switch"][aria-checked="true"]')].filter((el) => {
    if (!isVisible(el) || el.matches(':disabled, [aria-disabled="true"]') || !cookieContext(el)) return false
    const labels = el.matches('input') ? [...((el as HTMLInputElement).labels || [])].map((label) => label.textContent).join(' ') : ''
    const text = [el.getAttribute('aria-label'), labels, el.parentElement?.textContent].filter(Boolean).join(' ').slice(0, 800)
    return OPTIONAL_PURPOSE.test(text) && !REQUIRED_PURPOSE.test(text)
  })
}

export function findCookieRejectButtons(root: Document | ShadowRoot): HTMLElement[] {
  const found = new Set<HTMLElement>()
  for (const el of root.querySelectorAll<HTMLElement>(CMP_REJECT_SELECTORS)) {
    if (isClickableControl(el)) found.add(el)
  }
  for (const el of root.querySelectorAll<HTMLElement>('button, [role="button"], a')) {
    if (found.has(el) || el.closest('pre, code, #nova-risk-indicator') || !isVisible(el) || el.matches(':disabled, [aria-disabled="true"]')) continue
    const label = ((el.innerText || el.textContent || '').trim() || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim()
    if (!REJECT_TEXT.test(label) || !cookieContext(el)) continue
    found.add(el)
  }
  return [...found]
}

export function observeCookieConsent(doc: Document): () => void {
  const view = doc.defaultView!
  const handled = new WeakSet<Element>()
  const toggledBanners = new WeakSet<Element>()
  const roots = new Set<Document | ShadowRoot>([doc])
  let timer: number | undefined
  const schedule = (): void => {
    if (timer !== undefined) return
    timer = view.setTimeout(() => {
      timer = undefined
      for (const root of roots) {
        // Common shadow-DOM CMP hosts. Closed roots cannot be inspected.
        for (const host of root.querySelectorAll(
          '#usercentrics-root, #cmpbox, #didomi-host, #onetrust-banner-sdk, #CybotCookiebotDialog, ' +
          '.osano-cm-window, #truste-consent-track, .fc-consent-root, qc-cmp2-container, #qc-cmp2-container, ' +
          '[id^="sp_message_container"], cookie-consent, consent-manager, [id*="cookie" i], [id*="consent" i]',
        )) {
          if (host.shadowRoot && !roots.has(host.shadowRoot)) {
            roots.add(host.shadowRoot)
            observer.observe(host.shadowRoot, observerOptions)
          }
        }
        const unhandled = (elements: HTMLElement[]): HTMLElement[] => elements.filter((el) => !handled.has(el))
        let actions = unhandled(findCookieRejectButtons(root))
        if (!actions.length) {
          const toggles = unhandled(findCookieOptOutControls(root))
          if (toggles.length) {
            for (const toggle of toggles) {
              const banner = toggle.closest(COOKIE_BANNER)
              if (banner) toggledBanners.add(banner)
            }
            actions = toggles
          }
        }
        if (!actions.length) {
          const manage = unhandled(findCookiePreferenceButtons(root, 'manage'))
          const save = unhandled(findCookiePreferenceButtons(root, 'save'))
          const saveFirst = save.some((el) => {
            const banner = el.closest(COOKIE_BANNER)
            return Boolean(banner && toggledBanners.has(banner))
          })
          // Open preferences before saving when no optional toggles were changed.
          actions = saveFirst ? save : manage.length ? manage : save
        }
        for (const button of actions) {
          if (handled.has(button)) continue
          handled.add(button)
          button.click()
          schedule()
        }
      }
    }, 400)
  }
  const observerOptions: MutationObserverInit = {
    childList: true, subtree: true, attributes: true,
    attributeFilter: ['hidden', 'aria-hidden', 'class', 'style', 'aria-checked', 'aria-expanded', 'checked'],
  }
  const observer = new view.MutationObserver(schedule)
  observer.observe(doc, observerOptions)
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
