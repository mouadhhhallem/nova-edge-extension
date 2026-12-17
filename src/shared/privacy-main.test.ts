import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { runInNewContext } from 'node:vm'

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
