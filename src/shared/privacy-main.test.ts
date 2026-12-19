import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createContext, runInContext, runInNewContext } from 'node:vm'

test('main-world privacy protections execute and suppress tested APIs', () => {
  class NavigatorMock {}
  class HTMLAnchorElementMock {}
  class OfflineAudioContextMock {}
  class AnalyserNodeMock {
    context = new OfflineAudioContextMock()

    getFloatFrequencyData(array: Float32Array): void {
      array.fill(0)
    }

    getByteFrequencyData(array: Uint8Array): void {
      array.fill(0)
    }
  }
  class AudioBufferMock {
    samples = new Float32Array(100)

    getChannelData(): Float32Array {
      return this.samples
    }
  }
  class CanvasRenderingContext2DMock {
    canvas = { isConnected: false }
    pixels = new Uint8ClampedArray([10, 20, 30])

    getImageData(): { data: Uint8ClampedArray } {
      return { data: this.pixels }
    }

    save(): void {}
    restore(): void {}
    fillRect(): void {}
  }
  class HTMLCanvasElementMock {
    width = 4
    height = 4
    isConnected = false
    context = new CanvasRenderingContext2DMock()

    getContext(): CanvasRenderingContext2DMock {
      return this.context
    }

    toDataURL(): string {
      return 'data:image/png;base64,test'
    }
  }

  const navigator = Object.assign(new NavigatorMock(), {
    sendBeacon: (_url: string) => true,
    joinAdInterestGroup: () => undefined,
    runAdAuction: () => undefined,
  }) as NavigatorMock & {
    globalPrivacyControl?: boolean
    sendBeacon: (url: string) => boolean
    joinAdInterestGroup?: () => void
    runAdAuction?: () => void
  }
  const document = {
    browsingTopics: () => undefined,
    hasPrivateToken: () => undefined,
    hasRedemptionRecord: () => undefined,
  }
  const window = {
    sharedStorage: {},
    privateAggregation: {},
    fence: {},
    attributionReporting: {},
  }
  Object.defineProperty(HTMLAnchorElementMock.prototype, 'attributionSrc', {
    configurable: true,
    value: '',
  })

  const source = readFileSync(new URL('../../public/privacy-main.js', import.meta.url), 'utf8')
  runInNewContext(source, {
    AnalyserNode: AnalyserNodeMock,
    AudioBuffer: AudioBufferMock,
    CanvasRenderingContext2D: CanvasRenderingContext2DMock,
    document,
    HTMLAnchorElement: HTMLAnchorElementMock,
    HTMLCanvasElement: HTMLCanvasElementMock,
    location: { hostname: 'example.com' },
    Navigator: NavigatorMock,
    navigator,
    OfflineAudioContext: OfflineAudioContextMock,
    window,
  })

  assert.equal(navigator.globalPrivacyControl, true)
  assert.equal(navigator.sendBeacon('https://tracker.example/'), false)
  assert.equal(document.browsingTopics, undefined)
  assert.equal(navigator.joinAdInterestGroup, undefined)
  assert.equal(navigator.runAdAuction, undefined)
  assert.equal(Object.getOwnPropertyDescriptor(HTMLAnchorElementMock.prototype, 'attributionSrc'), undefined)
  assert.equal(window.sharedStorage, undefined)
  assert.equal(window.privateAggregation, undefined)
  assert.equal(window.fence, undefined)
  assert.equal(window.attributionReporting, undefined)

  const canvas = new HTMLCanvasElementMock()
  assert.notEqual(canvas.context.getImageData().data[0], 10)
  assert.notEqual(canvas.toDataURL(), '')

  const frequencyData = new Float32Array(40)
  new AnalyserNodeMock().getFloatFrequencyData(frequencyData)
  assert.notEqual(frequencyData[0], 0)
  assert.notEqual(new AudioBufferMock().getChannelData()[0], 0)
})

test('YouTube player filtering removes ad fields but preserves playback data and same-site beacons', async () => {
  class HeadersMock extends Map<string, string> {
    delete(name: string): boolean {
      return super.delete(name.toLowerCase())
    }
  }
  class ResponseMock {
    body: string
    init: { status: number; statusText: string; headers: HeadersMock }

    constructor(body: string, init: { status: number; statusText: string; headers: HeadersMock }) {
      this.body = body
      this.init = init
    }
  }
  class XhrMock {
    responseValue: unknown = {
      playerResponse: {
        adPlacements: [{ ad: true }],
        no_ads: false,
        videoDetails: { videoId: 'xhr-video' },
      },
    }

    open(..._args: unknown[]): void {}
    send(): void {}

    get response(): unknown {
      return this.responseValue
    }
  }

  const xhrOpen = XhrMock.prototype.open
  const playerResponse = {
    playerResponse: {
      adPlacements: [{ ad: true }],
      adSlots: [{ ad: true }],
      playerAds: [{ ad: true }],
      no_ads: false,
      legacyImportant: 'preserve',
      videoDetails: { videoId: 'video-id' },
    },
  }
  const originalResponse = {
    status: 200,
    statusText: 'OK',
    headers: new HeadersMock([['content-type', 'application/json'], ['content-length', '100']]),
    clone: () => ({
      text: async () => `)]}'\n${JSON.stringify(playerResponse)}`,
    }),
  }
  const originalFetch = async (..._args: unknown[]) => originalResponse
  const initialPlayerResponse = structuredClone(playerResponse)
  const window = { fetch: originalFetch, ytInitialPlayerResponse: initialPlayerResponse }
  const beacons: string[] = []
  const navigator = {
    sendBeacon: (url: string) => {
      beacons.push(url)
      return true
    },
  }
  const source = ['privacy-main.js', 'youtube-main.js'].map((file) =>
    readFileSync(new URL(`../../public/${file}`, import.meta.url), 'utf8')).join('\n')
  runInNewContext(source, {
    Headers: HeadersMock,
    Response: ResponseMock,
    XMLHttpRequest: XhrMock,
    URL,
    location: { hostname: 'www.youtube.com', href: 'https://www.youtube.com/watch?v=test', origin: 'https://www.youtube.com' },
    navigator,
    window,
  })

  const filteredResponse = await (
    window.fetch as unknown as (input: string) => Promise<ResponseMock>
  )('/youtubei/v1/player')
  const filteredBody = JSON.parse(filteredResponse.body.slice(filteredResponse.body.indexOf('\n') + 1))
  assert.equal(filteredBody.playerResponse.adPlacements, undefined)
  assert.equal(filteredBody.playerResponse.adSlots, undefined)
  assert.equal(filteredBody.playerResponse.playerAds, undefined)
  assert.equal(filteredBody.playerResponse.no_ads, false)
  assert.equal(filteredBody.playerResponse.legacyImportant, 'preserve')
  assert.deepEqual(filteredBody.playerResponse.videoDetails, { videoId: 'video-id' })
  assert.equal(filteredResponse.init.headers.has('content-length'), false)
  assert.equal(window.ytInitialPlayerResponse, initialPlayerResponse)
  assert.equal(window.ytInitialPlayerResponse.playerResponse.adPlacements, undefined)

  const xhr = new XhrMock()
  xhr.open('POST', '/youtubei/v1/player')
  xhr.send()
  const xhrResponse = xhr.response as { playerResponse: Record<string, unknown> }
  assert.equal(xhrResponse.playerResponse.adPlacements, undefined)
  assert.equal(xhrResponse.playerResponse.no_ads, false)
  assert.equal(XhrMock.prototype.open === xhrOpen, false)

  // Reusing an XHR for another API must not filter that API's payload.
  xhr.open('GET', '/unrelated-api')
  xhr.responseValue = { adPlacements: ['legitimate application data'] }
  xhr.send()
  assert.deepEqual(xhr.response, { adPlacements: ['legitimate application data'] })

  const unrelated = await window.fetch('https://other.example/youtubei/v1/player')
  assert.equal(unrelated, originalResponse)

  assert.equal(navigator.sendBeacon('/api/stats/qoe'), true)
  assert.equal(navigator.sendBeacon('https://tracker.example/beacon'), false)
  assert.deepEqual(beacons, ['/api/stats/qoe'])
})

test('YouTube nested feed/bootstrap filters preserve regular videos and unrelated ad text', () => {
  const window = {
    ytInitialData: { contents: { tabs: [{ content: { items: [
      { adSlotRenderer: { ad: true } },
      { richItemRenderer: { content: { videoRenderer: { videoId: 'real', title: 'this video has ads' } } } },
      { premiumUpsellRenderer: { title: 'Premium' } },
    ] } }] } },
    ytplayer: { config: { args: { player_response: JSON.stringify({ adPlacements: [1], streamingData: { formats: [{ itag: 18 }] } }) } } },
  }
  const json = { parse: JSON.parse, stringify: JSON.stringify }
  runInNewContext(readFileSync(new URL('../../public/youtube-main.js', import.meta.url), 'utf8'), {
    window, JSON: json, URL, location: { hostname: 'www.youtube.com', href: 'https://www.youtube.com/watch?v=test' },
  })
  const items = window.ytInitialData.contents.tabs[0]!.content.items
  assert.equal(items.length, 1)
  assert.equal(items[0]!.richItemRenderer!.content.videoRenderer.title, 'this video has ads')
  const config = JSON.parse(window.ytplayer.config.args.player_response)
  assert.equal(config.adPlacements, undefined)
  assert.equal(config.streamingData.formats[0].itag, 18)
  const boot = json.parse(JSON.stringify({ videoDetails: { videoId: 'v' }, streamingData: { formats: [18] }, adPlacements: [1] }))
  assert.equal(boot.adPlacements, undefined)
  assert.deepEqual(boot.streamingData.formats, [18])
  assert.deepEqual(json.parse('{"adPlacements":["unrelated application data"]}'), { adPlacements: ['unrelated application data'] })
})

test('YouTube outbound player requests receive current uBO attestation/referer edits without mutating callers', () => {
  const json = { parse: JSON.parse, stringify: JSON.stringify }
  const window: Record<string, unknown> = {}
  runInNewContext(readFileSync(new URL('../../public/youtube-main.js', import.meta.url), 'utf8'), {
    window,
    JSON: json,
    URL,
    location: { hostname: 'www.youtube.com', href: 'https://www.youtube.com/watch?v=test', origin: 'https://www.youtube.com' },
  })
  const base = (userAgent: string, clientName = 'WEB') => ({
    context: { client: { clientName, userAgent } },
    playbackContext: { contentPlaybackContext: { referer: 'https://www.youtube.com/watch?v=test' } },
  })

  const channelPayload = { ...base('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; channel'), attestationRequest: { token: 't' } }
  const channelJson = JSON.parse(json.stringify(channelPayload)) as typeof channelPayload & {
    params?: string
  }
  const channelClient = channelJson.context.client as typeof channelPayload.context.client & { clientScreen?: string }
  assert.equal(channelClient.clientScreen, 'CHANNEL')
  assert.equal(channelJson.playbackContext.contentPlaybackContext.referer, 'https://www.youtube.com/watch?v=test#reloadxhr')
  assert.equal((channelPayload.context.client as typeof channelPayload.context.client & { clientScreen?: string }).clientScreen, undefined)
  assert.equal(channelPayload.playbackContext.contentPlaybackContext.referer, 'https://www.youtube.com/watch?v=test')

  const oaeb = JSON.parse(json.stringify({
    ...base('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; oaeb'),
    attestationRequest: {},
  })) as { params?: string; playbackContext: { contentPlaybackContext: { referer: string } } }
  assert.equal(oaeb.params, 'oAEBogYBLg')
  assert.equal(oaeb.playbackContext.contentPlaybackContext.referer, 'https://www.youtube.com/watch?v=test#reloadxhr')

  const eafg = JSON.parse(json.stringify({
    ...base('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; eafg'),
    attestationRequest: {},
    playbackContext: { contentPlaybackContext: { referer: 'https://www.youtube.com/watch?v=test#reloadxhr' } },
  })) as { params?: string; playbackContext: { contentPlaybackContext: { referer: string } } }
  assert.equal(eafg.params, 'eAFgAQ')
  assert.equal(eafg.playbackContext.contentPlaybackContext.referer, 'https://www.youtube.com/watch?v=test#reloadxhr')

  const comment = JSON.parse(json.stringify({
    createCommentParams: { text: 'hello' },
    context: { client: { clientName: 'WEB', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; channel' } },
  })) as { context: { client: { userAgent: string } } }
  assert.equal(comment.context.client.userAgent, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143')

  const thirdPartyEmbed = JSON.parse(json.stringify({
    ...base('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; channel', 'WEB_EMBEDDED_PLAYER'),
  })) as { context: { client: { clientScreen?: string } } }
  assert.equal(thirdPartyEmbed.context.client.clientScreen, undefined)
  const serializedEmbed = JSON.parse(json.stringify({
    ...base('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; channel', 'WEB_EMBEDDED_PLAYER'),
    serializedThirdPartyEmbedConfig: '{}',
  })) as { context: { client: { clientScreen?: string } }; params?: string }
  assert.equal(serializedEmbed.context.client.clientScreen, 'CHANNEL')
  const serializedEafg = JSON.parse(json.stringify({
    ...base('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; eafg', 'WEB_EMBEDDED_PLAYER'),
    serializedThirdPartyEmbedConfig: '{}',
  })) as { params?: string }
  assert.equal(serializedEafg.params, 'eAFgAQ')

  const embeddedContext = JSON.parse(json.stringify({
    context: {
      client: { clientName: 'WEB', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; eafg' },
      thirdParty: { embeddedPlayerContext: {} },
    },
    playbackContext: { contentPlaybackContext: { referer: 'https://www.youtube.com/embed/test' } },
  })) as { playbackContext: { contentPlaybackContext: { referer: string } } }
  assert.equal(embeddedContext.playbackContext.contentPlaybackContext.referer, 'https://www.youtube.com/embed/test#reloadxhr')

  const normal = { message: 'hello', context: { client: { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143; channel' } } }
  assert.equal(json.stringify(normal), JSON.stringify(normal))
})

test('YouTube anti-abnormality hooks recover fake buffering and ignore detection callbacks', async () => {
  const docListeners = new Map<string, Array<() => void>>()
  let mutationCallback: (() => void) | undefined
  class MutationObserverMock {
    constructor(callback: () => void) {
      mutationCallback = callback
    }
    observe(): void {}
    disconnect(): void {}
  }
  let state = {
    response: {
      videoDetails: { videoId: 'vid123', isLive: false },
      playbackTracking: { videostatsPlaybackUrl: { baseUrl: 'https://www.youtube.com/api/stats/playback?reloadxhr' } },
      playerConfig: { playbackStartConfig: { startSeconds: 30 } },
      playabilityStatus: { status: 'OK' },
    },
    stats: { debug_info: 'USDAI', buffer_health_seconds: '0.00 s', resolution: '0x0' },
    progress: { duration: 100, loaded: 0, current: 30 },
    buffering: true,
  }
  const loads: Array<[string, number]> = []
  const seeks: number[] = []
  const player = {
    getPlayerResponse: () => state.response,
    getStatsForNerds: () => state.stats,
    getProgressState: () => state.progress,
    getPlayerStateObject: () => ({ isBuffering: state.buffering }),
    loadVideoById: (id: string, start: number) => loads.push([id, start]),
    seekTo: (value: number) => seeks.push(value),
    getPlaylistId: () => null,
  }
  const document = {
    readyState: 'loading',
    addEventListener(type: string, callback: () => void) {
      docListeners.set(type, [...(docListeners.get(type) ?? []), callback])
    },
    getElementById(id: string) {
      return id === 'movie_player' ? player : null
    },
    querySelector: () => null,
  }
  const location = {
    hostname: 'www.youtube.com',
    href: 'https://www.youtube.com/watch?v=test&t=30',
    search: '?v=test&t=30',
    origin: 'https://www.youtube.com',
  }
  const ytcfg = {
    data_: {
      INNERTUBE_CONTEXT: {
        client: { clientName: 'WEB', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143 Safari/537.36' },
      },
    },
  }
  const sandbox: Record<string, unknown> = {
    document,
    location,
    URL,
    URLSearchParams,
    MutationObserver: MutationObserverMock,
    ytcfg,
  }
  const context = createContext(sandbox)
  sandbox.window = runInContext('globalThis', context)
  runInContext(readFileSync(new URL('../../public/youtube-main.js', import.meta.url), 'utf8'), context)
  const client = ytcfg.data_.INNERTUBE_CONTEXT.client as { userAgent: string; clientScreen?: string }
  const originalUserAgent = client.userAgent

  for (const callback of docListeners.get('DOMContentLoaded') ?? []) callback()
  assert.ok(mutationCallback)
  assert.equal(loads.length, 0)

  // YouTube's snackbar/abnormality check triggers the UA-marker retry.
  runInContext("new Map().has('onSnackbarMessage')", context)
  mutationCallback!()
  assert.match(client.userAgent, /; oaeb\)/)
  assert.deepEqual(loads, [['vid123', 30]])

  runInContext("new Map().has('onSnackbarMessage')", context)
  mutationCallback!()
  assert.match(client.userAgent, /; eafg\)/)
  assert.deepEqual(loads, [['vid123', 30], ['vid123', 30]])

  runInContext("new Map().has('onSnackbarMessage')", context)
  mutationCallback!()
  assert.equal(client.userAgent, originalUserAgent)
  assert.equal(loads.length, 2)

  // The 104-byte Uint8Array push is the other attestation trigger.
  location.href = 'https://www.youtube.com/'
  mutationCallback!()
  location.href = 'https://www.youtube.com/watch?v=test&t=30'
  runInContext('const list = []; list.push(new Uint8Array(104));', context)
  mutationCallback!()
  assert.match(client.userAgent, /; oaeb\)/)
  assert.equal(loads.length, 3)

  // Real ad telemetry keeps the ad-skip path instead of cycling user-agent.
  state = {
    ...state,
    stats: { debug_info: 'SSAP, AD', buffer_health_seconds: '0.00 s', resolution: '0x0' },
  }
  mutationCallback!()
  assert.deepEqual(seeks, [100])

  // Detection callbacks are neutered while ordinary Promise callbacks still run.
  await runInContext(`
    Promise.resolve()
      .then(function onAbnormalityDetected() { globalThis.badHook = 1 })
      .then(function normalCallback() { globalThis.goodHook = 1 })
  `, context)
  assert.equal(sandbox.badHook, undefined)
  assert.equal(sandbox.goodHook, 1)
})
