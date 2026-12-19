import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { JSDOM } from 'jsdom'
import {
  findCookieOptOutControls,
  findCookiePreferenceButtons,
  findCookieRejectButtons,
  getScamActionContext,
  isAdblockWall,
  observeCookieConsent,
} from './page-safety.ts'
import { analyzeDomSignals, analyzeUrlLocally, isReputablePlatform } from './local-analyzer.ts'
import { DEFAULT_SETTINGS } from './types.ts'
import { buildUrlThreatRule, threatRuleId } from './url-rules.ts'
import { observeYoutubeAds } from './youtube-dom.ts'

function page(html: string, url = 'https://github.com/mouadhhhallem/nova-edge-extension'): JSDOM {
  const dom = new JSDOM(html, { url, pretendToBeVisual: true, runScripts: 'outside-only' })
  // jsdom does not lay out elements. Supply measurable boxes; computed styles,
  // visibility attributes, selectors and DOM events still use the real DOM.
  dom.window.HTMLElement.prototype.getClientRects = function () {
    return [this.getBoundingClientRect()] as unknown as DOMRectList
  }
  dom.window.HTMLElement.prototype.getBoundingClientRect = () => ({
    x: 0, y: 0, top: 0, left: 0, right: 1000, bottom: 600, width: 1000, height: 600, toJSON() {},
  })
  return dom
}

test('GitHub README and large normal sections mentioning adblock are never walls', () => {
  const dom = page(`<main><article class="markdown-body"><div id="readme">
    <h1>NOVA adblock extension</h1><p>Test the message: disable your adblocker to continue.</p>
    <pre><code>adblock detected</code></pre></div></article></main>
    <section id="guide">How to disable your adblocker</section>
    <div role="dialog" id="legit">NOVA adblock settings <button>Save</button></div>`)
  try {
    for (const el of dom.window.document.querySelectorAll<HTMLElement>('main, article, div, section, pre, code')) {
      assert.equal(isAdblockWall(el), false, el.outerHTML)
    }
    assert.equal(analyzeUrlLocally(dom.window.location.href, DEFAULT_SETTINGS).severity, 'safe')
  } finally { dom.window.close() }
})

test('only a visible obstructing anti-adblock instruction qualifies for dismissal', () => {
  const dom = page(`<div id="wall" style="position:fixed;z-index:1001">Please disable your adblocker to continue <button>Reload</button></div>
    <dialog open id="dialog">Ad blocker detected <button>Reload</button></dialog>
    <div hidden id="hidden" style="position:fixed">Disable your adblocker</div>`)
  try {
    assert.equal(isAdblockWall(dom.window.document.querySelector<HTMLElement>('#wall')!), true)
    assert.equal(isAdblockWall(dom.window.document.querySelector<HTMLElement>('#dialog')!), true)
    assert.equal(isAdblockWall(dom.window.document.querySelector<HTMLElement>('#hidden')!), false)
  } finally { dom.window.close() }
})

test('cookie rejection excludes unrelated Decline buttons, close buttons and acceptance', () => {
  const dom = page(`<button aria-label="Decline invitation">Decline</button>
    <div role="dialog"><p>Invitation to a project</p><button id="invite">Reject</button></div>
    <div id="cookie-banner"><p>We use cookies for tracking.</p>
      <button id="accept">Accept all</button><button id="reject">Reject all</button>
      <button id="close">Close</button></div>
    <div id="onetrust-close-btn-container"><button>Close</button></div>
    <div class="cc-window"><button class="cc-dismiss">Got it</button></div>`)
  try {
    assert.deepEqual(findCookieRejectButtons(dom.window.document).map((el) => el.id), ['reject'])
  } finally { dom.window.close() }
})

test('cookie control supports explicit CMP rejection and localized necessary-only actions', () => {
  const dom = page(`<div id="onetrust-banner-sdk"><button id="onetrust-reject-all-handler">Reject</button></div>
    <div class="cookie-banner">Cookies <button id="fr">Continuer sans accepter</button>
      <button id="de">Nur notwendige Cookies</button><button id="aria" aria-label="Reject all"> </button>
      <button hidden id="hidden">Reject all</button><button disabled id="disabled">Reject all</button></div>`)
  try {
    assert.deepEqual(findCookieRejectButtons(dom.window.document).map((el) => el.id), ['onetrust-reject-all-handler', 'fr', 'de', 'aria'])
  } finally { dom.window.close() }
})

test('CMP adapters cover OneTrust, Cookiebot, Didomi, Usercentrics shadow, TrustArc, Osano, Funding Choices and Sourcepoint frames', () => {
  const doms: JSDOM[] = []
  const check = (html: string, url: string, expectedReject: string[], expectedManage: string[] = [], expectedSave: string[] = []) => {
    const dom = page(html, url)
    doms.push(dom)
    const doc = dom.window.document
    assert.deepEqual(findCookieRejectButtons(doc).map((el) => el.id || el.className), expectedReject, html)
    assert.deepEqual(findCookiePreferenceButtons(doc, 'manage').map((el) => el.id || el.className), expectedManage, html)
    assert.deepEqual(findCookiePreferenceButtons(doc, 'save').map((el) => el.id || el.className), expectedSave, html)
  }
  try {
    check(
      `<div id="onetrust-banner-sdk"><button id="onetrust-pc-btn-handler">Cookies Settings</button>
        <button id="onetrust-reject-all-handler">Reject All</button><button id="onetrust-accept-btn-handler">Accept All</button></div>
       <div id="onetrust-pc-sdk"><button class="ot-pc-refuse-all-handler">Reject All</button>
        <button class="save-preference-btn-handler">Confirm My Choices</button></div>`,
      'https://shop.example/', ['onetrust-reject-all-handler', 'ot-pc-refuse-all-handler'], ['onetrust-pc-btn-handler'], ['save-preference-btn-handler'],
    )
    check(
      `<div id="CybotCookiebotDialog"><button id="CybotCookiebotDialogBodyButtonDecline">Deny</button>
        <button id="CybotCookiebotDialogBodyLevelButtonCustomize">Customize</button>
        <button id="CybotCookiebotDialogBodyLevelButtonLevelOptinAllowSelection">Allow selection</button></div>`,
      'https://shop.example/', ['CybotCookiebotDialogBodyButtonDecline'], ['CybotCookiebotDialogBodyLevelButtonCustomize'], ['CybotCookiebotDialogBodyLevelButtonLevelOptinAllowSelection'],
    )
    check(
      `<div id="didomi-host"><button class="didomi-continue-without-agreeing">Continue without agreeing</button>
        <button id="didomi-notice-disagree-button">Disagree</button>
        <button id="didomi-notice-learn-more-button">Learn more</button></div>`,
      'https://shop.example/', ['didomi-continue-without-agreeing', 'didomi-notice-disagree-button'], ['didomi-notice-learn-more-button'],
    )
    check(
      `<div id="truste-consent-track"><button id="truste-consent-required">Required Only</button>
        <button id="truste-consent-button">More Information</button><button id="truste-consent-submit">Submit Preferences</button></div>`,
      'https://shop.example/', ['truste-consent-required'], ['truste-consent-button'], ['truste-consent-submit'],
    )
    check(
      `<div class="osano-cm-window"><button class="osano-cm-denyAll">Deny All</button>
        <button class="osano-cm-manage">Manage Preferences</button><button class="osano-cm-save">Save Preferences</button></div>`,
      'https://shop.example/', ['osano-cm-denyAll'], ['osano-cm-manage'], ['osano-cm-save'],
    )
    check(
      `<div class="fc-consent-root"><div class="fc-dialog-container">
        <button class="fc-button fc-cta-do-not-consent">Do not consent</button>
        <button class="fc-button fc-cta-manage-options">Manage options</button>
        <button class="fc-button fc-cta-consent">Consent</button></div></div>`,
      'https://shop.example/', ['fc-button fc-cta-do-not-consent'], ['fc-button fc-cta-manage-options'],
    )
    check(
      `<div id="sp_message_container_123"><button class="sp_choice_type_REJECT_ALL" title="Reject All">Reject All</button>
        <button class="sp_choice_type_SAVE_AND_EXIT" title="Save &amp; Exit">Save &amp; Exit</button></div>`,
      'https://cdn.privacy-mgmt.com/index.html', ['sp_choice_type_REJECT_ALL'], [], ['sp_choice_type_SAVE_AND_EXIT'],
    )
    // Consent-manager frames are trusted by host even without CMP-specific CSS hooks.
    check(
      `<button id="frame-reject">Reject All</button><button id="accept">Accept All</button>`,
      'https://consent.cookiebot.com/uc.js', ['frame-reject'],
    )
    check(
      `<div class="sp-message-container"><button title="Reject">Reject</button></div>`,
      'https://cdn.privacy-mgmt.com/index.html', [''],
    )
  } finally { doms.forEach((dom) => dom.window.close()) }

  const shadowDom = page('<div id="usercentrics-root"></div>')
  try {
    const shadow = shadowDom.window.document.querySelector('#usercentrics-root')!.attachShadow({ mode: 'open' })
    shadow.innerHTML = `<div data-testid="uc-deny-all-button" role="button">Deny all</div>
      <button data-testid="uc-manage-button">Manage</button><button data-testid="uc-save-button">Save</button>
      <label><input type="checkbox" checked> Analytics cookies</label>
      <label><input type="checkbox" checked disabled> Strictly necessary cookies</label>`
    assert.deepEqual(findCookieRejectButtons(shadow).map((el) => el.getAttribute('data-testid')), ['uc-deny-all-button'])
    assert.deepEqual(findCookiePreferenceButtons(shadow, 'manage').map((el) => el.textContent), ['Manage'])
    assert.deepEqual(findCookiePreferenceButtons(shadow, 'save').map((el) => el.textContent), ['Save'])
    const toggles = findCookieOptOutControls(shadow)
    assert.equal(toggles.length, 1)
    assert.equal(toggles[0]!.parentElement?.textContent?.includes('Analytics'), true)
  } finally { shadowDom.window.close() }
})

test('Quantcast shadow CMP is handled end to end through manage, opt-out toggles and save', async () => {
  const dom = page('<div id="qc-cmp2-container"></div>')
  const doc = dom.window.document
  const shadow = doc.querySelector('#qc-cmp2-container')!.attachShadow({ mode: 'open' })
  shadow.innerHTML = `<div class="qc-cmp2-summary-buttons">
    <button id="accept" mode="primary">Accept All</button>
    <button id="manage" mode="secondary">Manage</button></div>`
  let accepted = false
  shadow.querySelector('#accept')!.addEventListener('click', () => { accepted = true })
  shadow.querySelector('#manage')!.addEventListener('click', () => {
    shadow.querySelector('.qc-cmp2-summary-buttons')!.remove()
    const prefs = doc.createElement('div')
    prefs.className = 'qc-cmp2-preferences'
    prefs.innerHTML = `<label><input id="perf" type="checkbox" checked> Performance Cookies</label>
      <button id="confirm">Confirm My Choices</button>`
    shadow.append(prefs)
    shadow.querySelector('#perf')!.addEventListener('change', () => { (shadow.querySelector('#perf') as HTMLInputElement).checked = false })
    shadow.querySelector('#confirm')!.addEventListener('click', () => {
      shadow.innerHTML = ''
      dom.window.dispatchEvent(new dom.window.Event('nova-qc-saved'))
    })
  })
  const saved = new Promise<void>((resolve) => dom.window.addEventListener('nova-qc-saved', () => resolve(), { once: true }))
  const stop = observeCookieConsent(doc)
  try {
    await saved
    assert.equal(accepted, false)
  } finally { stop(); dom.window.close() }
})

test('cookie observer handles late banners and shadow CMPs, then stops cleanly', async () => {
  const dom = page('<div id="usercentrics-root"></div>')
  const doc = dom.window.document
  const shadow = doc.querySelector('#usercentrics-root')!.attachShadow({ mode: 'open' })
  let clicks = 0
  const stop = observeCookieConsent(doc)
  try {
    shadow.innerHTML = '<div class="cookie-banner">Cookies <button>Reject all</button></div>'
    shadow.querySelector('button')!.addEventListener('click', () => { clicks++ })
    await new Promise((resolve) => dom.window.setTimeout(resolve, 450))
    assert.equal(clicks, 1)
    doc.body.insertAdjacentHTML('beforeend', '<div class="cookie-banner">Cookies <button id="late">Reject all</button></div>')
    doc.querySelector('#late')!.addEventListener('click', () => { clicks++ })
    await new Promise((resolve) => dom.window.setTimeout(resolve, 450))
    assert.equal(clicks, 2)
    stop()
    doc.body.insertAdjacentHTML('beforeend', '<div class="cookie-banner">Cookies <button id="after">Reject all</button></div>')
    doc.querySelector('#after')!.addEventListener('click', () => { clicks++ })
    await new Promise((resolve) => dom.window.setTimeout(resolve, 450))
    assert.equal(clicks, 2)
  } finally { stop(); dom.window.close() }
})

test('scam text alone does not block educational pages; active lures do', () => {
  const signals = {
    url: 'https://security-journal.org/scams', hasPasswordInput: false, isHttpNonLocal: false,
    scarewareMatches: ['Fake virus warning'], clickjackOverlayCount: 0,
    suspiciousIframeCount: 0, externalScriptDomains: 0, deceptiveDownloadCount: 0, walletDrainerMatches: [],
  }
  assert.equal(analyzeDomSignals(signals, DEFAULT_SETTINGS), null)
  const dom = page('<div role="dialog">Your computer is infected <a href="tel:18001234567">Call support now</a></div>', 'https://fake-helpdesk.net/')
  try {
    const context = getScamActionContext(dom.window.document)
    assert.equal(context.scamActionContext, true)
    assert.equal(analyzeDomSignals({ ...signals, ...context }, DEFAULT_SETTINGS)?.severity, 'threat')
  } finally { dom.window.close() }
  const wallet = page('<textarea placeholder="Enter your 12-word seed phrase"></textarea>', 'https://wallet-verify.vercel.app/')
  try {
    const context = getScamActionContext(wallet.window.document)
    assert.equal(context.walletSecretInput, true)
    assert.equal(isReputablePlatform('wallet-verify.vercel.app'), false)
    assert.equal(isReputablePlatform('untrusted.github.io'), false)
    assert.equal(isReputablePlatform('sites.google.com'), false)
    assert.equal(analyzeDomSignals({ ...signals, ...context, url: wallet.window.location.href, scarewareMatches: [], walletDrainerMatches: ['Seed phrase prompt'] }, DEFAULT_SETTINGS)?.severity, 'threat')
  } finally { wallet.window.close() }
})

test('learned threat rules match only the exact URL, including literal query characters', () => {
  const bad = 'https://example.org/bad?q=a.b+z&x=(a)|b'
  const rule = buildUrlThreatRule(bad, '/blocked.html')!
  const regex = new RegExp(rule.condition.regexFilter!)
  assert.equal(regex.test(new URL(bad).href), true)
  for (const safe of ['https://example.org/', 'https://example.org/good', bad + '&safe=1', 'https://example.org/bad?q=axb+z&x=(a)|b']) {
    assert.equal(regex.test(safe), false, safe)
  }
  assert.equal(rule.condition.requestDomains, undefined)
  assert.equal(rule.condition.isUrlFilterCaseSensitive, true)
  assert.equal(threatRuleId(bad), threatRuleId(bad + '#section'))
})

test('popup guard blocks scripted opens and synthetic links while preserving same-tab navigation', () => {
  const dom = page('<a id="link" target="_blank" href="https://ad.example/">Ad</a>')
  const calls: unknown[][] = []
  dom.window.open = ((...args: unknown[]) => { calls.push(args); return dom.window }) as unknown as typeof dom.window.open
  try {
    const source = readFileSync(new URL('../../public/popup-guard.js', import.meta.url), 'utf8')
    dom.window.eval(source)
    assert.equal(dom.window.open('https://ad.example/'), null)
    assert.equal(dom.window.open('https://ad.example/', 'named-popup'), null)
    assert.equal(calls.length, 0)
    dom.window.open('/account', '_self')
    assert.equal(calls.length, 1)
    const event = new dom.window.MouseEvent('click', { bubbles: true, cancelable: true })
    assert.equal(dom.window.document.querySelector('#link')!.dispatchEvent(event), false)
    assert.equal(event.defaultPrevented, true)
    dom.window.eval(source)
    assert.equal(dom.window.open('/ad'), null)
  } finally { dom.window.close() }
})

test('popup form guard checks submitter targets while preserving same-tab and reset controls', () => {
  const dom = page('<form target="_self"><button id="popup" formtarget="_blank">Go</button><button id="reset" type="reset">Reset</button></form>')
  const doc = dom.window.document
  const form = doc.querySelector('form')!
  const popup = doc.querySelector<HTMLButtonElement>('#popup')!
  let submissions = 0
  dom.window.HTMLFormElement.prototype.submit = () => { submissions++ }
  dom.window.HTMLFormElement.prototype.requestSubmit = () => { submissions++ }
  try {
    dom.window.eval(readFileSync(new URL('../../public/popup-guard.js', import.meta.url), 'utf8'))
    form.requestSubmit(popup)
    assert.equal(submissions, 0)
    assert.equal(popup.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true })), false)
    form.submit()
    form.requestSubmit()
    assert.equal(submissions, 2)
    form.target = '_blank'
    form.submit()
    assert.equal(submissions, 2)
    assert.equal(doc.querySelector('#reset')!.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true })), true)
  } finally { dom.window.close() }
})

test('YouTube skip observer follows player replacements and leaves normal video untouched', async () => {
  const dom = page('<div id="movie_player"><video></video><button class="ytp-ad-skip-button">Skip</button></div>', 'https://www.youtube.com/watch?v=test')
  const doc = dom.window.document
  let clicks = 0
  doc.addEventListener('click', () => { clicks++ })
  const stop = observeYoutubeAds(doc)
  const flush = () => new Promise((resolve) => dom.window.setTimeout(resolve, 0))
  try {
    assert.equal(clicks, 0)
    doc.querySelector('#movie_player')!.classList.add('ad-showing')
    await flush()
    assert.equal(clicks, 1)
    const video = doc.querySelector('video')!
    assert.equal(video.currentTime, 0)
    assert.equal(video.muted, true)
    assert.equal(video.playbackRate, 16)
    doc.querySelector('#movie_player')!.classList.remove('ad-showing')
    await flush()
    assert.equal(video.muted, false)
    assert.equal(video.playbackRate, 1)
    doc.querySelector('#movie_player')!.outerHTML = '<div id="movie_player" class="ad-showing"><button class="ytp-skip-ad-button" disabled>Skip</button></div>'
    await flush()
    assert.equal(clicks, 1)
    doc.querySelector('button')!.removeAttribute('disabled')
    await flush()
    assert.equal(clicks, 2)
    stop()
    assert.equal(doc.querySelector('#nova-youtube-ads'), null)
    doc.querySelector('button')!.outerHTML = '<button class="ytp-skip-ad-button">Skip</button>'
    await flush()
    assert.equal(clicks, 2)
  } finally { stop(); dom.window.close() }
})

test('YouTube observer suppresses the new interruption snackbar, legacy toast and enforcement dialog without hiding normal notices', async () => {
  const dom = page(`<div id="movie_player"><video></video></div>
    <snackbar-container>
      <div class="ytSnackbarContainerSnackbarContainer" id="normal-snack"><snackbar-view-model>Link copied to clipboard</snackbar-view-model></div>
    </snackbar-container>`, 'https://www.youtube.com/watch?v=test')
  const doc = dom.window.document
  const stop = observeYoutubeAds(doc)
  const flush = () => new Promise((resolve) => dom.window.setTimeout(resolve, 0))
  try {
    const stack = doc.querySelector('snackbar-container')!
    stack.insertAdjacentHTML('beforeend', `<div class="ytSnackbarContainerSnackbarContainer ytSnackbarContainerOpened" id="anti-snack" style="display: flex"><snackbar-view-model><span>Experiencing interruptions?</span><span>Find out why</span></snackbar-view-model></div>`)
    doc.body.insertAdjacentHTML('beforeend', `<div id="toast" class="yt-notification-action-renderer"><div id="text-container"><yt-formatted-string>Experiencing interruptions? Find out why</yt-formatted-string></div></div>`)
    await flush()
    assert.equal(doc.querySelector<HTMLElement>('#anti-snack')!.style.display, 'none')
    assert.equal(doc.querySelector<HTMLElement>('#toast')!.style.display, 'none')
    assert.equal(doc.querySelector<HTMLElement>('#normal-snack')!.style.display, '')
    assert.ok(doc.querySelector('#normal-snack snackbar-view-model'))

    // Late text inserted into an already-mounted snackbar is still caught.
    const late = doc.createElement('snackbar-view-model')
    stack.prepend(late)
    await flush()
    late.textContent = 'Experiencing interruptions?'
    await flush()
    assert.equal(late.style.display, 'none')

    // Full-page enforcement warning is hidden and the scroll lock is released.
    doc.body.style.overflow = 'hidden'
    doc.body.insertAdjacentHTML('beforeend', `<tp-yt-iron-overlay-backdrop class="opened" id="backdrop"></tp-yt-iron-overlay-backdrop>
      <tp-yt-paper-dialog id="enforce"><ytd-enforcement-message-view-model>
        <p>Ad blockers violate YouTube's Terms of Service</p><p>Video playback is blocked unless YouTube is allowlisted or the ad blocker is disabled.</p>
      </ytd-enforcement-message-view-model></tp-yt-paper-dialog>
      <tp-yt-paper-dialog id="normal-dialog"><p>Settings</p><button>Close</button></tp-yt-paper-dialog>`)
    await flush()
    assert.equal(doc.querySelector<HTMLElement>('#enforce')!.style.display, 'none')
    assert.equal(doc.querySelector<HTMLElement>('#backdrop')!.style.display, 'none')
    assert.equal(doc.querySelector<HTMLElement>('#normal-dialog')!.style.display, '')
    assert.equal(doc.body.style.overflow, '')

    stop()
    assert.equal(doc.querySelector<HTMLElement>('#anti-snack')!.style.display, 'flex')
  } finally { stop(); dom.window.close() }
})
