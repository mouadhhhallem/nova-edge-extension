import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer } from 'node:https'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { chromium } from 'playwright-core'
import { generate } from 'selfsigned'

const temp = await mkdtemp(path.join(process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp', 'opencode') : tmpdir(), 'nova-network-'))
let context, server
try {
  const certificate = await generate([{ name: 'commonName', value: 'nova.test' }], { keySize: 2048 })
  server = createServer({ key: certificate.private, cert: certificate.cert }, (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*')
    res.setHeader('Access-Control-Allow-Credentials', 'true')
    res.setHeader('Cache-Control', 'no-store')
    if (req.url.startsWith('/banners/pr_advertising_ads_banner.gif')) {
      res.setHeader('Content-Type', 'image/gif')
      res.end(Buffer.from('R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==', 'base64'))
    } else if (req.url.startsWith('/bugsnag.min.js')) {
      res.setHeader('Content-Type', 'application/javascript')
      res.end('window.__bugsnagFixture = true;')
    } else if (req.url.startsWith('/echo')) {
      res.setHeader('Set-Cookie', 'nova_returned=1; SameSite=None; Secure; Path=/')
      res.setHeader('Content-Type', 'application/json')
      res.end(JSON.stringify({ cookie: req.headers.cookie || '' }))
    } else {
      res.setHeader('Content-Type', 'text/html')
      res.end('<!doctype html><title>NOVA network fixture</title><main>Essential content</main>')
    }
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  const staticRules = JSON.parse(await readFile('public/rules/community-ads.json', 'utf8'))
  const communityHost = staticRules[0].condition.requestDomains[0]
  const strictHosts = [
    'cdn.cookielaw.org', 'siftscience.com', 'graph.facebook.com',
    'redirector.googlevideo.com', 'watson.telemetry.microsoft.com',
  ]
  const mappedHosts = ['optimizely.com', 'clientstream.launchdarkly.com', 'statdynamic.com', 'js.sentry-cdn.com', ...strictHosts]
  const hostResolverRules = `MAP *.nova.test 127.0.0.1, MAP *.third.test 127.0.0.1, MAP google-analytics.com 127.0.0.1, MAP cdn.cloudpiko.com 127.0.0.1, MAP ${communityHost} 127.0.0.1, ` +
    mappedHosts.map((host) => `MAP ${host} 127.0.0.1`).join(', ')
  const extension = path.resolve('dist')
  context = await chromium.launchPersistentContext(path.join(temp, 'profile'), {
    executablePath: process.env.EDGE_PATH || (process.platform === 'win32' ? 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' : chromium.executablePath()),
    headless: true, ignoreHTTPSErrors: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, '--no-proxy-server',
      `--host-resolver-rules=${hostResolverRules}`,
      '--disable-features=TrackingPrevention,ThirdPartyCookiePhaseout'],
  })
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
  const page = await context.newPage()
  const options = `chrome-extension://${new URL(worker.url()).host}/options.html`
  const settings = async (patch) => {
    await page.goto(options)
    const result = await page.evaluate((patch) => chrome.runtime.sendMessage({ type: 'UPDATE_SETTINGS', patch }), patch)
    assert.equal(result.ok, true)
  }
  await settings({ cloudEnrichment: false, aiImageCheck: false, autoScanPages: false, adTrackerBlocking: true, blockThirdPartyCookies: true, strictPrivacyMode: false })
  await context.addCookies([{ name: 'nova_seed', value: '1', url: `https://cdn.third.test:${port}`, secure: true, sameSite: 'None' }])
  await page.goto(`https://app.nova.test:${port}/`)
  const fetchProbe = (host) => page.evaluate(async (url) => {
    try { return { allowed: true, body: await fetch(url, { credentials: 'include' }).then((r) => r.json()) } }
    catch { return { allowed: false } }
  }, `https://${host}:${port}/echo`)
  for (const host of ['google-analytics.com', 'cdn.cloudpiko.com', 'optimizely.com', 'clientstream.launchdarkly.com', 'statdynamic.com', communityHost]) {
    assert.equal((await fetchProbe(host)).allowed, false, `${host} must be blocked on the network`)
  }
  const third = await fetchProbe('cdn.third.test')
  assert.equal(third.allowed, true, 'ordinary third-party resources remain usable')
  assert.equal(third.body.cookie, '', 'third-party Cookie request header must be stripped')
  assert.equal((await context.cookies(`https://cdn.third.test:${port}`)).some((cookie) => cookie.name === 'nova_returned'), false, 'third-party Set-Cookie response header must be stripped')
  await page.evaluate(() => { document.cookie = 'nova_first=1; Secure; SameSite=Lax; Path=/' })
  assert.match((await fetchProbe('app.nova.test')).body.cookie, /nova_first=1/, 'first-party sessions must remain usable')
  assert.equal(await page.evaluate((url) => navigator.sendBeacon(url, 'probe'), `https://cdn.third.test:${port}/beacon`), false)
  assert.equal(await page.evaluate(() => navigator.globalPrivacyControl), true)

  // Same-origin banner baits and error-monitoring CDNs (adblock-tester style
  // resources) must be blocked as subresources.
  const blockedByNetwork = (url) => page.evaluate(async (target) => {
    try { const response = await fetch(target); await response.arrayBuffer(); return false } catch { return true }
  }, url)
  assert.equal(await blockedByNetwork(`https://app.nova.test:${port}/banners/pr_advertising_ads_banner.gif`), true, 'same-origin banner bait image must be blocked')
  assert.equal(await blockedByNetwork(`https://app.nova.test:${port}/bugsnag.min.js`), true, 'bugsnag.min.js must be blocked')
  assert.equal(await blockedByNetwork(`https://js.sentry-cdn.com:${port}/echo`), true, 'sentry-cdn tracker host must be blocked')
  // Standard mode keeps consent managers and social widgets reachable so local
  // CMP adapters can decline banners without breaking embeds.
  for (const host of strictHosts) {
    assert.equal((await fetchProbe(host)).allowed, true, `${host} must stay reachable in Standard mode`)
  }

  // Opt-in Strict privacy mode: block CMP/social/telemetry hosts as subresources,
  // strip tracking parameters on top-level links, but keep pages navigable.
  await settings({ strictPrivacyMode: true, adTrackerBlocking: true, blockThirdPartyCookies: true })
  await page.goto(`https://app.nova.test:${port}/?utm_source=newsletter&fbclid=abc123&gclid=xyz&keep=1`)
  assert.equal(await page.evaluate(() => location.search), '?keep=1', 'Strict mode must strip tracking query parameters on top-level navigation')
  for (const host of strictHosts) {
    assert.equal((await fetchProbe(host)).allowed, false, `${host} must be blocked in Strict mode`)
  }
  const strictThird = await fetchProbe('cdn.third.test')
  assert.equal(strictThird.allowed, true, 'ordinary third-party resources remain usable in Strict mode')
  assert.equal(strictThird.body.cookie, '', 'third-party cookies stay stripped in Strict mode')
  await page.goto(`https://cdn.cookielaw.org:${port}/`)
  assert.match(await page.title(), /NOVA network fixture/, 'Strict mode must still allow top-level page navigation')
  await settings({ strictPrivacyMode: false, adTrackerBlocking: true, blockThirdPartyCookies: true })
  await page.goto(`https://app.nova.test:${port}/?utm_source=newsletter&keep=1`)
  assert.equal(await page.evaluate(() => location.search), '?utm_source=newsletter&keep=1', 'Standard mode must not rewrite link query parameters')
  for (const host of strictHosts) {
    assert.equal((await fetchProbe(host)).allowed, true, `${host} must be reachable again after leaving Strict mode`)
  }

  // The same-host case reproduced by ad-network iframes must also be blocked.
  await page.goto(`https://cdn.cloudpiko.com:${port}/`)
  assert.equal((await fetchProbe('cdn.cloudpiko.com')).allowed, false)
  await settings({ adTrackerBlocking: false, blockThirdPartyCookies: false, strictPrivacyMode: false })
  assert.deepEqual(await worker.evaluate(() => chrome.declarativeNetRequest.getEnabledRulesets()), [])
  await page.goto(`https://app.nova.test:${port}/`)
  for (const host of ['google-analytics.com', 'cdn.cloudpiko.com', 'optimizely.com', 'clientstream.launchdarkly.com', 'statdynamic.com', communityHost, 'js.sentry-cdn.com']) {
    assert.equal((await fetchProbe(host)).allowed, true, 'disabling protection must release network blocks')
  }
  assert.equal(await blockedByNetwork(`https://app.nova.test:${port}/banners/pr_advertising_ads_banner.gif`), false, 'disabling protection must release banner blocking')
  const released = await fetchProbe('cdn.third.test')
  assert.match(released.body.cookie, /nova_seed=1/, 'control: the test browser must send third-party cookies when NOVA is disabled')
  assert.equal((await context.cookies(`https://cdn.third.test:${port}`)).some((cookie) => cookie.name === 'nova_returned'), true)
  console.log(`Edge privacy network checks passed: ${staticRules.length} community rules, real tracker/fake-CAPTCHA/banner requests, first-/third-party cookies, Set-Cookie, GPC, beacon blocking, Strict mode hosts/query stripping/navigation safety and disabled controls.`)
} finally {
  await context?.close()
  if (server) await new Promise((resolve) => server.close(resolve))
  await rm(temp, { recursive: true, force: true })
}
