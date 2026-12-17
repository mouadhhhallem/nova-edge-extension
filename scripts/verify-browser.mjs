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
  await page.goto(`chrome-extension://${new URL(worker.url()).host}/options.html`)
  const disabled = await page.evaluate(() => chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS', patch: { popupBlocking: false, adTrackerBlocking: false },
  }))
  assert.equal(disabled.ok, true)
  assert.equal(await worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).length), 0)
  await page.goto('https://www.youtube.com/watch?v=nova-fixture')
  assert.deepEqual(await page.evaluate(() => window.ytInitialPlayerResponse.adPlacements), [1])
  assert.equal(await page.evaluate(() => Boolean(window[Symbol.for('nova.popupGuard')])), false)
  console.log(`Edge integration passed: ${configuration.rules.length} dynamic rules; fake CAPTCHA and cookie/GPC protection in frames, GitHub content, popups, stale inspections, YouTube response/player replacement and unskippable ad fallback, settings toggles.`)
} finally {
  await context?.close()
  await rm(profile, { recursive: true, force: true })
}
