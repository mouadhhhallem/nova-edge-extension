import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { chromium } from 'playwright-core'

const profile = await mkdtemp(path.join(process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp', 'opencode') : tmpdir(), 'nova-edge-check-'))
const extension = path.resolve('dist')
let context
try {
  context = await chromium.launchPersistentContext(profile, {
    executablePath: process.env.EDGE_PATH || (process.platform === 'win32' ? 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' : chromium.executablePath()),
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  })
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
  await worker.evaluate(async () => {
    await chrome.storage.local.set({ nova_settings_v1: { cloudEnrichment: false, aiImageCheck: false } })
  })
  // Wait on actual registration rather than sleeping for extension initialization.
  const page = await context.newPage()
  await page.goto(`chrome-extension://${new URL(worker.url()).host}/options.html`)
  await page.waitForFunction(async () => (await chrome.scripting.getRegisteredContentScripts()).length === 2)
  const configuration = await worker.evaluate(async () => ({
    scripts: await chrome.scripting.getRegisteredContentScripts(),
    rules: await chrome.declarativeNetRequest.getDynamicRules(),
  }))
  assert(configuration.rules.length > 200)
  for (const urlFilter of ['/pagead.js', '/widget/ads.']) {
    assert(configuration.rules.some((rule) =>
      rule.condition.urlFilter === urlFilter &&
      ['script', 'xmlhttprequest'].every((type) => rule.condition.resourceTypes?.includes(type)),
    ), `missing first-party script and fetch blocking rule for ${urlFilter}`)
  }
  assert(configuration.scripts.some((script) => script.id === 'nova-popup-guard' && script.allFrames))
  assert(!configuration.rules.some((rule) => rule.condition.requestDomains?.includes('redirector.googlevideo.com')))
  assert(!configuration.rules.some((rule) => rule.condition.requestDomains?.includes('cdn.cookielaw.org')))
  for (const host of ['optimizely.com', 'clientstream.launchdarkly.com', 'statdynamic.com']) {
    assert(configuration.rules.some((rule) => rule.condition.requestDomains?.includes(host)), `missing tracker rule for ${host}`)
  }
  assert(configuration.rules.some((rule) => rule.condition.urlFilter === '||vk.com/rtrg'))
  for (const host of ['sentry-cdn.com', 'd2wy8f7a9ursnm.cloudfront.net']) {
    assert(configuration.rules.some((rule) => rule.condition.requestDomains?.includes(host)), `missing adblock-tester host block for ${host}`)
  }
  assert(configuration.rules.some((rule) => rule.condition.urlFilter === '/bugsnag.min.js'))
  const bannerRules = configuration.rules.filter((rule) => rule.condition.regexFilter?.includes('banner'))
  assert(bannerRules.length >= 1, 'missing same-origin banner bait regex rules')
  assert(bannerRules.some((rule) => {
    const pattern = new RegExp(rule.condition.regexFilter)
    return pattern.test('https://shop.example/banners/pr_advertising_ads_banner.gif') &&
      rule.condition.resourceTypes?.includes('image') &&
      !rule.condition.resourceTypes?.includes('main_frame')
  }), 'banner bait rules must match advertising banner files and never main_frame navigation')
  assert(bannerRules.every((rule) => {
    const pattern = new RegExp(rule.condition.regexFilter)
    return !pattern.test('https://shop.example/banners/product-photo.jpg') &&
      !pattern.test('https://shop.example/products/advertising-banner-design-service')
  }), 'banner bait rules must not touch normal images or pages')
  assert(!configuration.rules.some((rule) => rule.id >= 1_002_800), 'Strict privacy rules must stay off by default')
  for (const host of ['cdn.cookielaw.org', 'siftscience.com', 'graph.facebook.com', 'watson.telemetry.microsoft.com']) {
    assert(!configuration.rules.some((rule) => rule.condition.requestDomains?.includes(host)), `${host} must stay reachable in Standard mode`)
  }
  let threatPageScriptRan = false
  await page.exposeFunction('reportThreatPageScript', () => { threatPageScriptRan = true })
  const threatTabId = await worker.evaluate(async () => (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id)
  assert.equal(typeof threatTabId, 'number')
  await context.route('https://nova-threat-test.invalid/**', (route) => route.fulfill({
    contentType: 'text/html',
    body: '<!doctype html><script>window.reportThreatPageScript()</script><p>Threat fixture</p>',
  }))
  try {
    await page.goto('https://nova-threat-test.invalid/?nova_test=red', { timeout: 10000 })
  } catch {
    // The background redirect can cancel Playwright's in-flight navigation.
  }
  await worker.evaluate((tabId) => new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      chrome.tabs.onUpdated.removeListener(onUpdated)
      reject(new Error('NOVA did not redirect the first-visit threat navigation.'))
    }, 15000)
    const finish = (tab) => {
      if (tab.url?.startsWith(chrome.runtime.getURL('blocked.html'))) {
        clearTimeout(timeout)
        chrome.tabs.onUpdated.removeListener(onUpdated)
        resolve(tab.url)
      }
    }
    const onUpdated = (updatedTabId, _changeInfo, tab) => {
      if (updatedTabId === tabId) finish(tab)
    }
    chrome.tabs.onUpdated.addListener(onUpdated)
    chrome.tabs.get(tabId, finish)
  }), threatTabId)
  assert.equal(threatPageScriptRan, false, 'first-visit threat page must be redirected before its inline script runs')
  const html = `<!doctype html><main><article class="markdown-body"><h1>NOVA extension</h1>
    <div id="readme">Adblock detected: instructions to disable your adblocker.</div></article></main>
    <div id="cookie-banner">We use cookies <button id="reject">Reject all</button></div>
    <div role="dialog">Project invitation <button id="invite">Decline</button></div>
    <script>window.invitesDeclined=0; document.querySelector('#invite').onclick=()=>window.invitesDeclined++;
    document.querySelector('#reject').onclick=()=>{document.querySelector('#cookie-banner').remove();window.rejected=true};</script>`
  await context.route('https://github.com/mouadhhhallem/nova-edge-extension', (route) => route.fulfill({ contentType: 'text/html', body: html }))
  await page.goto('https://github.com/mouadhhhallem/nova-edge-extension')
  await page.waitForSelector('#nova-risk-indicator', { state: 'attached' })
  await page.waitForFunction(() => window.rejected === true)
  assert(await page.locator('#readme').isVisible())
  assert.equal(await page.evaluate(() => window.invitesDeclined), 0)
  const staleInspection = await worker.evaluate(async () => {
    const [tab] = await chrome.tabs.query({ url: 'https://github.com/*' })
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => chrome.runtime.sendMessage({
        type: 'SCAN_DOM_SIGNALS',
        signals: {
          url: 'https://github.com/previous-document', hasPasswordInput: false, isHttpNonLocal: false,
          scarewareMatches: ['Your computer is infected'], clickjackOverlayCount: 1,
          suspiciousIframeCount: 0, externalScriptDomains: 0, deceptiveDownloadCount: 0,
          walletDrainerMatches: [], scamActionContext: true,
        },
      }),
    })
    return result.result
  })
  assert.equal(staleInspection.ok, false)
  assert.equal(staleInspection.error, 'Ignored an inspection from a previous page.')
  assert.equal(await page.evaluate(() => window.open('https://example.org/ad') === null), true)
  await page.evaluate(() => {
    document.body.insertAdjacentHTML('beforeend', '<iframe srcdoc="<script>window.blocked = window.open(\'https://example.org/ad\') === null<\/script>"></iframe>')
  })
  await page.waitForFunction(() => document.querySelector('iframe')?.contentWindow?.blocked === true)

  const deceptive = `<div class="pl-ca0843f2a5e7d293c826930890ccf5f5" id="lure"><a target="_blank">
    <h1>CONFIRM YOU ARE NOT A ROBOT</h1><p>Click the button</p><div>I'm not a robot</div>
    <img src="https://cdn.cloudpiko.com/sb/notifications/utility/default/robot/333111/img/banner.png"></a></div>`
  await page.evaluate((markup) => {
    document.body.insertAdjacentHTML('beforeend', markup)
    const frame = document.createElement('iframe')
    frame.id = 'privacy-frame'
    frame.srcdoc = `${markup}<div id="cookie-banner">Cookies <button id="reject">Reject all</button></div><script>document.querySelector('#reject').onclick=()=>{window.rejected=true;document.querySelector('#cookie-banner').remove()}<\/script>`
    document.body.append(frame)
  }, deceptive)
  await page.waitForFunction(() => document.querySelector('#lure')?.style.display === 'none')
  await page.waitForFunction(() => {
    const frame = document.querySelector('#privacy-frame')?.contentWindow
    return frame?.document.querySelector('#lure')?.style.display === 'none' && frame.rejected === true && frame.navigator.globalPrivacyControl === true
  })

  // Real YouTube origin with deterministic player payloads; no external ads/accounts.
  await context.route('https://www.youtube.com/watch?v=nova-fixture', (route) => route.fulfill({
    contentType: 'text/html', body: `<!doctype html><div id="movie_player"><video></video><button class="ytp-skip-ad-button">Skip</button></div>
    <script>window.skips=0;document.querySelector('button').onclick=()=>window.skips++;
    window.ytInitialPlayerResponse={adPlacements:[1],streamingData:{formats:[{itag:18}]},videoDetails:{videoId:'fixture'}};</script>`,
  }))
  await context.route('https://www.youtube.com/youtubei/v1/player', (route) => route.fulfill({
    contentType: 'application/json', body: JSON.stringify({ adPlacements: [1], videoDetails: { videoId: 'fetched' }, streamingData: { formats: [{ itag: 18 }] } }),
  }))
  await context.route('https://www.youtube.com/watch?v=nova-abnormality-fixture', (route) => route.fulfill({
    contentType: 'text/html', body: `<!doctype html><div id="movie_player"></div>
    <script>
      window.__ytPlayerLoads = [];
      window.ytcfg = { data_: { INNERTUBE_CONTEXT: { client: { clientName: 'WEB', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143 Safari/537.36' } } } };
      const player = document.getElementById('movie_player');
      player.getPlayerResponse = () => ({
        videoDetails: { videoId: 'fixture-abn', isLive: false },
        playbackTracking: { videostatsPlaybackUrl: { baseUrl: 'https://www.youtube.com/api/stats/playback?reloadxhr' } },
        playerConfig: { playbackStartConfig: { startSeconds: 12 } },
        playabilityStatus: { status: 'OK' },
      });
      player.getStatsForNerds = () => ({ debug_info: 'USDAI', buffer_health_seconds: '0.00 s', resolution: '0x0' });
      player.getProgressState = () => ({ duration: 120, loaded: 0, current: 12 });
      player.getPlayerStateObject = () => ({ isBuffering: true });
      player.loadVideoById = (id, start) => { window.__ytPlayerLoads.push([id, start]); };
      player.seekTo = () => {};
      player.getPlaylistId = () => null;
      window.__ytPlayerReady = true;
    </script>`,
  }))
  await page.goto('https://www.youtube.com/watch?v=nova-fixture')
  await page.waitForSelector('#nova-youtube-ads', { state: 'attached' })
  const initial = await page.evaluate(() => window.ytInitialPlayerResponse)
  assert.equal(initial.adPlacements, undefined)
  assert.equal(initial.streamingData.formats[0].itag, 18)
  assert.equal(await page.evaluate(() => window.skips), 0)
  await page.evaluate(() => document.querySelector('#movie_player').classList.add('ad-showing'))
  await page.waitForFunction(() => window.skips === 1)
  await page.evaluate(() => {
    document.querySelector('#movie_player').outerHTML = '<div id="movie_player" class="ad-showing"><button class="ytp-skip-ad-button">Skip</button></div>'
    document.querySelector('button').onclick = () => window.skips++
  })
  await page.waitForFunction(() => window.skips === 2)
  const result = await page.evaluate(async () => {
    return fetch('/youtubei/v1/player', { method: 'POST' }).then((response) => response.json())
  })
  assert.equal(result.adPlacements, undefined)
  assert.equal(result.videoDetails.videoId, 'fetched')
  await page.evaluate(() => {
    const request = {
      attestationRequest: {},
      context: { client: { clientName: 'WEB', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; channel' } },
      playbackContext: { contentPlaybackContext: { referer: 'https://www.youtube.com/watch?v=nova-fixture' } },
    }
    window.__novaOutboundEdited = JSON.parse(JSON.stringify(request))
    window.__novaOutboundOriginal = request.context.client.clientScreen === undefined &&
      !request.playbackContext.contentPlaybackContext.referer.endsWith('#reloadxhr')
    window.__novaBadCallback = 0
    window.__novaGoodCallback = 0
    Promise.resolve()
      .then(function onAbnormalityDetected() { window.__novaBadCallback = 1 })
      .then(function normalCallback() { window.__novaGoodCallback = 1 })
  })
  await page.waitForFunction(() => window.__novaGoodCallback === 1)
  const abnormality = await page.evaluate(() => ({
    edited: window.__novaOutboundEdited,
    originalUntouched: window.__novaOutboundOriginal,
    bad: window.__novaBadCallback,
  }))
  assert.equal(abnormality.edited.context.client.clientScreen, 'CHANNEL')
  assert.equal(abnormality.edited.playbackContext.contentPlaybackContext.referer, 'https://www.youtube.com/watch?v=nova-fixture#reloadxhr')
  assert.equal(abnormality.originalUntouched, true)
  assert.equal(abnormality.bad, 0)
  // Real media metadata crosses extension worlds; page-defined mock properties do not.
  const audio = Buffer.alloc(44 + 3 * 8000 * 2)
  audio.write('RIFF'); audio.writeUInt32LE(audio.length - 8, 4); audio.write('WAVEfmt ', 8)
  audio.writeUInt32LE(16, 16); audio.writeUInt16LE(1, 20); audio.writeUInt16LE(1, 22)
  audio.writeUInt32LE(8000, 24); audio.writeUInt32LE(16000, 28)
  audio.writeUInt16LE(2, 32); audio.writeUInt16LE(16, 34); audio.write('data', 36); audio.writeUInt32LE(audio.length - 44, 40)
  await context.route('https://www.youtube.com/nova-ad.wav', (route) => route.fulfill({ contentType: 'audio/wav', body: audio }))
  await page.evaluate(async () => {
    const player = document.querySelector('#movie_player')
    player.classList.remove('ad-showing')
    player.innerHTML = '<video></video>'
    const video = player.querySelector('video')
    await new Promise((resolve, reject) => {
      video.oncanplay = resolve
      video.onerror = () => reject(new Error('Ad media fixture failed to load'))
      video.src = '/nova-ad.wav'
      video.load()
    })
    video.playbackRate = 1.25
    player.classList.add('ad-showing')
  })
  await page.waitForFunction(() => document.querySelector('video').muted && document.querySelector('video').playbackRate === 16)
  await page.evaluate(() => document.querySelector('#movie_player').classList.remove('ad-showing'))
  try {
    await page.waitForFunction(() => !document.querySelector('video').muted && document.querySelector('video').playbackRate === 1.25, null, { timeout: 3000 })
  } catch (error) {
    const state = await page.evaluate(() => ({ muted: document.querySelector('video').muted, rate: document.querySelector('video').playbackRate, classes: document.querySelector('#movie_player').className }))
    throw new Error(`Ad playback restore failed: ${JSON.stringify(state)}`, { cause: error })
  }
  await page.goto('https://www.youtube.com/watch?v=nova-abnormality-fixture')
  await page.waitForFunction(() => window.__ytPlayerReady === true)
  await page.evaluate(() => {
    new Map().has('onSnackbarMessage')
    document.body.append(document.createElement('div'))
  })
  await page.waitForFunction(() => window.__ytPlayerLoads.length === 1)
  const recovery = await page.evaluate(() => ({
    loads: window.__ytPlayerLoads,
    ua: window.ytcfg.data_.INNERTUBE_CONTEXT.client.userAgent,
  }))
  assert.deepEqual(recovery.loads, [['fixture-abn', 12]])
  assert.match(recovery.ua, /; oaeb\)/)
  // Webmail fixture on a manifest-matched local origin: inbox row dot plus a
  // full-body banner for the opened message and its hidden link destination.
  const webmailFixture = `<!doctype html><title>NOVA Mail fixture</title>
    <div data-nova-mail-row data-sender="PayPal Billing &lt;service@paypal-account-verify.xyz&gt;"
      data-subject="Your account has been suspended" data-snippet="Short inbox preview"
      data-body="Full hidden body text: please confirm your password and send the one-time verification code."
      data-spam="false"><span data-nova-mail-anchor>Message</span></div>
    <div id="open-mail" data-nova-mail-open data-sender="Billing &lt;billing@acme-supplies.com&gt;"
      data-subject="Invoice overdue — verify your account">
      <p id="open-body">Hidden full body line: confirm your account and share the one-time code shown on your phone.
        <a href="https://paypal-account-verify.xyz/login?token=fixture">Review invoice</a></p>
    </div>`
  await context.route('http://127.0.0.1:8787/webmail-fixture', (route) => route.fulfill({
    contentType: 'text/html', body: webmailFixture,
  }))
  await page.goto('http://127.0.0.1:8787/webmail-fixture')
  await page.waitForSelector('[data-nova-mail-row] .nova-mail-dot')
  const rowDot = await page.locator('[data-nova-mail-row] .nova-mail-dot').evaluate((el) => ({
    severity: el.dataset.severity,
    title: el.getAttribute('title'),
  }))
  assert.equal(rowDot.severity, 'threat')
  assert.match(rowDot.title, /High-confidence/)
  await page.waitForSelector('.nova-mail-banner')
  const mailBanner = await page.locator('.nova-mail-banner').evaluate((el) => ({
    text: el.textContent,
    beforeBody: el.nextElementSibling?.id === 'open-body',
    hasDetails: Boolean(el.querySelector('.nova-mail-banner-details')),
    hasDeep: Boolean(el.querySelector('.nova-mail-banner-deep')),
  }))
  assert.match(mailBanner.text, /NOVA Mail: High-confidence/)
  assert.match(mailBanner.text, /1 link/)
  assert.equal(mailBanner.beforeBody, true)
  assert.equal(mailBanner.hasDetails && mailBanner.hasDeep, true)
  await page.click('.nova-mail-banner [aria-label="Hide NOVA mail banner"]')
  await page.waitForFunction(() => !document.querySelector('.nova-mail-banner'))
  await page.waitForTimeout(150)
  assert.equal(await page.locator('.nova-mail-banner').count(), 0, 'dismissed mail banner must stay hidden')
  assert.equal(await page.locator('[data-nova-mail-row] .nova-mail-dot').count(), 1)
  await page.click('[data-nova-mail-row] .nova-mail-dot')
  await page.waitForFunction(() => Boolean(document.querySelector('#nova-mail-popover')?.style.left))

  // Real-world CMP capture fixtures: adapters must act on selectors, shadow DOM
  // and consent-manager iframes, not just plain cookie text.
  const oneTrustHtml = `<!doctype html><div id="onetrust-banner-sdk">
    <button id="onetrust-reject-all-handler">Reject All</button><button id="onetrust-accept-btn-handler">Accept All</button></div>
    <script>window.otState={rejected:false,accepted:false};
      document.querySelector('#onetrust-reject-all-handler').onclick=()=>{window.otState.rejected=true;document.querySelector('#onetrust-banner-sdk').remove()};
      document.querySelector('#onetrust-accept-btn-handler').onclick=()=>{window.otState.accepted=true};</script>`
  const didomiHtml = `<!doctype html><div id="didomi-host">
    <button class="didomi-continue-without-agreeing">Continue without agreeing</button><button>Agree and close</button></div>
    <script>window.didomiRejected=false;
      document.querySelector('.didomi-continue-without-agreeing').onclick=()=>{window.didomiRejected=true;document.querySelector('#didomi-host').remove()};</script>`
  const quantcastHtml = `<!doctype html><div id="qc-cmp2-container"></div>
    <script>
      const host = document.querySelector('#qc-cmp2-container')
      const shadow = host.attachShadow({ mode: 'open' })
      window.qcState = { accepted: false, saved: false, perf: true }
      shadow.innerHTML = '<div class="qc-cmp2-summary-buttons"><button id="qc-accept">Accept All</button><button id="qc-manage">Manage</button></div>'
      shadow.querySelector('#qc-accept').onclick = () => { window.qcState.accepted = true }
      shadow.querySelector('#qc-manage').onclick = () => {
        shadow.innerHTML = '<div class="qc-cmp2-preferences"><label><input id="perf" type="checkbox" checked> Performance Cookies</label><button id="qc-confirm">Confirm My Choices</button></div>'
        const perf = shadow.querySelector('#perf')
        perf.addEventListener('change', () => { window.qcState.perf = perf.checked })
        shadow.querySelector('#qc-confirm').onclick = () => { window.qcState.saved = true; shadow.innerHTML = '' }
      }
    </script>`
  const sourcepointPage = `<!doctype html><title>Sourcepoint fixture</title>
    <iframe id="cmp-frame" src="https://cdn.privacy-mgmt.com/sp_message_fixture.html" style="width:320px;height:120px"></iframe>`
  const sourcepointFrame = `<!doctype html><div class="sp-message-container">
    <button id="sp-reject" title="Reject All">Reject All</button><button id="sp-accept">Accept All</button></div>
    <script>window.spRejected=false;
      document.querySelector('#sp-reject').onclick=()=>{window.spRejected=true;document.querySelector('.sp-message-container').remove()};</script>`
  await context.route('https://nova-cmp-fixture.test/**', (route) => {
    const pathname = new URL(route.request().url()).pathname
    const bodies = { '/onetrust': oneTrustHtml, '/didomi': didomiHtml, '/quantcast': quantcastHtml, '/sourcepoint': sourcepointPage }
    route.fulfill({ contentType: 'text/html', body: bodies[pathname] || '<!doctype html><p>Unknown fixture</p>' })
  })
  await context.route('https://cdn.privacy-mgmt.com/sp_message_fixture.html', (route) => route.fulfill({ contentType: 'text/html', body: sourcepointFrame }))

  await page.goto('https://nova-cmp-fixture.test/onetrust')
  await page.waitForFunction(() => window.otState?.rejected === true, null, { timeout: 5000 })
  assert.equal(await page.evaluate(() => window.otState.accepted), false)
  await page.goto('https://nova-cmp-fixture.test/didomi')
  await page.waitForFunction(() => window.didomiRejected === true, null, { timeout: 5000 })
  await page.goto('https://nova-cmp-fixture.test/quantcast')
  await page.waitForFunction(() => window.qcState?.saved === true, null, { timeout: 5000 })
  assert.equal(await page.evaluate(() => window.qcState.accepted), false)
  assert.equal(await page.evaluate(() => window.qcState.perf), false)
  await page.goto('https://nova-cmp-fixture.test/sourcepoint')
  await page.waitForSelector('#cmp-frame')
  const spFrame = page.frames().find((frame) => frame.url().includes('cdn.privacy-mgmt.com/sp_message_fixture.html'))
  assert(spFrame, 'Sourcepoint fixture iframe did not load')
  await spFrame.waitForFunction(() => window.spRejected === true, null, { timeout: 5000 })

  // Standard vs Strict UI difference and live DNR rule switching.
  const extensionHome = `chrome-extension://${new URL(worker.url()).host}`
  const waitForStrictRules = (present) => worker.evaluate(async (wantPresent) => {
    const started = Date.now()
    while (Date.now() - started < 5000) {
      const rules = await chrome.declarativeNetRequest.getDynamicRules()
      const strict = rules.filter((rule) => rule.id >= 1_002_800)
      if ((strict.length > 0) === wantPresent && (!wantPresent || strict.some((rule) => rule.condition.requestDomains?.includes('cdn.cookielaw.org')))) return strict
      await new Promise((resolve) => setTimeout(resolve, 50))
    }
    return (await chrome.declarativeNetRequest.getDynamicRules()).filter((rule) => rule.id >= 1_002_800)
  }, present)
  await page.goto(`${extensionHome}/popup.html`)
  await page.waitForFunction(() => document.documentElement.dataset.settingsReady === 'true')
  assert.equal(await page.locator('#mode-strict').getAttribute('aria-pressed'), 'false')
  const standardCopy = await page.locator('#mode-desc').innerText()
  assert.match(standardCopy, /Blocks ads, trackers/i)
  await page.click('#mode-strict')
  await page.waitForFunction(() => document.querySelector('#mode-badge')?.textContent?.includes('Strict'))
  const strictCopy = await page.locator('#mode-desc').innerText()
  assert.notEqual(strictCopy, standardCopy)
  assert.match(strictCopy, /consent-manager|telemetry|tracking/i)
  const strictSettings = await page.evaluate(() => chrome.runtime.sendMessage({ type: 'GET_SETTINGS' }))
  assert.equal(strictSettings.settings.strictPrivacyMode, true)
  const strictRules = await waitForStrictRules(true)
  for (const host of ['cdn.cookielaw.org', 'siftscience.com', 'graph.facebook.com', 'watson.telemetry.microsoft.com']) {
    assert(strictRules.some((rule) => rule.condition.requestDomains?.includes(host)), `Strict mode missing ${host}`)
  }
  const stripRule = strictRules.find((rule) => rule.action.type === 'redirect')
  assert(stripRule?.action.redirect?.transform?.queryTransform?.removeParams?.includes('fbclid'), 'Strict mode missing URL tracking-parameter redirect rule')
  await page.goto(`${extensionHome}/options.html`)
  await page.waitForFunction(() => document.querySelector('#strictPrivacyMode')?.checked === true)
  await page.goto(`${extensionHome}/popup.html`)
  await page.waitForFunction(() => document.documentElement.dataset.settingsReady === 'true')
  assert.equal(await page.locator('#mode-strict').getAttribute('aria-pressed'), 'true')
  await page.click('#mode-standard')
  await page.waitForFunction(() => document.querySelector('#mode-standard')?.getAttribute('aria-pressed') === 'true')
  const clearedRules = await waitForStrictRules(false)
  assert.equal(clearedRules.length, 0, 'Standard mode must remove Strict privacy rules')
  const standardSettings = await page.evaluate(() => chrome.runtime.sendMessage({ type: 'GET_SETTINGS' }))
  assert.equal(standardSettings.settings.strictPrivacyMode, false)

  await page.goto(`${extensionHome}/options.html`)
  const disabled = await page.evaluate(() => chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS', patch: { popupBlocking: false, adTrackerBlocking: false },
  }))
  assert.equal(disabled.ok, true)
  assert.equal(await worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).length), 0)
  await page.goto('https://www.youtube.com/watch?v=nova-fixture')
  assert.deepEqual(await page.evaluate(() => window.ytInitialPlayerResponse.adPlacements), [1])
  assert.equal(await page.evaluate(() => Boolean(window[Symbol.for('nova.popupGuard')])), false)
  console.log(`Edge integration passed: ${configuration.rules.length} dynamic rules; fake CAPTCHA and cookie/GPC protection in frames, GitHub content, popups, stale inspections, YouTube response/player replacement and interruption-notice suppression, webmail row dots/open-email banner, settings toggles.`)
} finally {
  await context?.close()
  await rm(profile, { recursive: true, force: true })
}
