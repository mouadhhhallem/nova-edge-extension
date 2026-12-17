import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { JSDOM } from 'jsdom'
import { compileCommunityRules } from './community-rules.ts'
import { findDeceptiveAds, observeDeceptiveAds } from './deceptive-ads.ts'
import { findCookieOptOutControls, findCookiePreferenceButtons, observeCookieConsent } from './page-safety.ts'
import { observeYoutubeAds } from './youtube-dom.ts'

test('community snapshot is reproducible, preserves playback/CMPs, and uses native third-party rules', () => {
  const source = readFileSync(new URL('../../public/rules/source/hagezi-light.txt', import.meta.url), 'utf8')
  const rules = compileCommunityRules(source)
  assert.deepEqual(rules, JSON.parse(readFileSync(new URL('../../public/rules/community-ads.json', import.meta.url), 'utf8')))
  assert.ok(rules.flatMap((rule) => rule.condition.requestDomains || []).length > 50_000)
  for (const rule of rules) {
    assert.equal(rule.condition.domainType, 'thirdParty')
    assert.deepEqual(rule.condition.excludedResourceTypes, ['main_frame'])
    assert.ok(rule.condition.requestDomains!.length <= 500)
    assert.ok(rule.condition.excludedRequestDomains!.includes('googlevideo.com'))
    assert.ok(rule.condition.excludedRequestDomains!.includes('cookielaw.org'))
  }
  assert.equal(compileCommunityRules('||youtube.com^\n||cdn.cookielaw.org^').length, 0)
  assert.throws(() => compileCommunityRules('||example.com^$script'), /unsupported syntax/)
})

test('screenshot fake-CAPTCHA template is hidden without hiding the player or real CAPTCHA', () => {
  const token = 'pl-ca0843f2a5e7d293c826930890ccf5f5'
  const dom = new JSDOM(`<main><video id="movie"></video>
    <div class="${token}" style="position:absolute"><a target="_blank" class="${token}__finlink">
    <h1>CONFIRM YOU ARE NOT A ROBOT</h1><p>Click the button</p>
    <img src="https://cdn.cloudpiko.com/sb/notifications/utility/default/robot/333111/img/banner.png">
    <div>I'm not a robot</div></a></div>
    <div id="captcha"><iframe src="https://www.google.com/recaptcha/api2/anchor"></iframe></div>
    </main>`, { url: 'https://flix2nite.org/watch/movie/1300968' })
  const doc = dom.window.document
  try {
    assert.equal(findDeceptiveAds(doc).length, 1)
    const stop = observeDeceptiveAds(doc)
    assert.equal(doc.querySelector<HTMLElement>(`.${token}`)!.style.display, 'none')
    assert.equal(doc.querySelector('main')!.getAttribute('style'), null)
    assert.equal(doc.querySelector('#captcha')!.getAttribute('style'), null)
    assert.equal(doc.querySelector('#movie')!.getAttribute('style'), null)
    stop()
    assert.equal(doc.querySelector<HTMLElement>(`.${token}`)!.style.display, '')
  } finally { dom.window.close() }
})

test('cookie preferences identify optional controls and preserve required cookies and unrelated settings', () => {
  const dom = new JSDOM(`<div role="dialog"><p>Cookie preferences</p>
    <label>Analytics <input id="analytics" type="checkbox" checked></label>
    <label>Marketing <input id="marketing" type="checkbox" checked></label>
    <label>Essential always active <input id="essential" type="checkbox" checked disabled></label>
    <button id="save">Save preferences</button><button id="accept">Accept all</button></div>
    <div><button id="unrelated">Save settings</button></div>`, { pretendToBeVisual: true })
  dom.window.HTMLElement.prototype.getClientRects = () => [{}] as unknown as DOMRectList
  try {
    assert.deepEqual(findCookieOptOutControls(dom.window.document).map((el) => el.id), ['analytics', 'marketing'])
    assert.deepEqual(findCookiePreferenceButtons(dom.window.document, 'save').map((el) => el.id), ['save'])
  } finally { dom.window.close() }
})

test('cookie observer prefers preferences over an early save and saves only after opting out', async () => {
  const dom = new JSDOM('<div id="cookie-banner">We use cookies <button id="manage">Manage preferences</button><button id="early">Save preferences</button></div>', { pretendToBeVisual: true })
  dom.window.HTMLElement.prototype.getClientRects = () => [{}] as unknown as DOMRectList
  const doc = dom.window.document
  let earlySaved = false
  let saved = false
  doc.querySelector('#early')!.addEventListener('click', () => { earlySaved = true })
  doc.querySelector('#manage')!.addEventListener('click', () => {
    doc.querySelector('#cookie-banner')!.innerHTML = 'Cookie preferences <label>Analytics <input type="checkbox" checked></label><button id="save">Save choices</button>'
    doc.querySelector('#save')!.addEventListener('click', () => {
      saved = !doc.querySelector<HTMLInputElement>('input')!.checked
      doc.querySelector('#cookie-banner')!.remove()
    })
  })
  const stop = observeCookieConsent(doc)
  try {
    await new Promise((resolve) => dom.window.setTimeout(resolve, 1800))
    assert.equal(earlySaved, false)
    assert.equal(saved, true)
  } finally { stop(); dom.window.close() }
})

test('unskippable YouTube ad media advances only during explicit ad state and restores playback', async () => {
  const dom = new JSDOM('<div id="movie_player"><video></video></div>', { pretendToBeVisual: true })
  const doc = dom.window.document
  const video = doc.querySelector('video')!
  Object.defineProperties(video, {
    duration: { value: 30 },
    seekable: { value: { length: 1, start: () => 0, end: () => 30 } },
  })
  video.playbackRate = 1.25
  const stop = observeYoutubeAds(doc)
  const flush = () => new Promise((resolve) => dom.window.setTimeout(resolve, 0))
  try {
    assert.equal(video.currentTime, 0)
    assert.equal(video.playbackRate, 1.25)
    doc.querySelector('#movie_player')!.classList.add('ad-showing')
    await flush()
    assert.ok(video.currentTime > 29.9)
    assert.equal(video.muted, true)
    doc.querySelector('#movie_player')!.classList.remove('ad-showing')
    await flush()
    assert.equal(video.muted, false)
    assert.equal(video.playbackRate, 1.25)
    video.currentTime = 2
    await flush()
    assert.equal(video.currentTime, 2)
  } finally { stop(); dom.window.close() }
})
