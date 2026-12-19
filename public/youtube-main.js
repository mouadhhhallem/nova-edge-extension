// YouTube-only MAIN-world response filtering, installed only with ad blocking on.
;(() => {
  if (!/(^|\.)(?:youtube\.com|youtube-nocookie\.com)$/i.test(location.hostname)) return
  const marker = Symbol.for('nova.youtubeAds')
  if (window[marker]) return
  window[marker] = true

  const parse = JSON.parse
  const stringify = JSON.stringify
  const adFields = new Set(['adPlacements', 'adSlots', 'playerAds', 'adBreakHeartbeatParams', 'adBreakParams', 'adConfig'])
  const adRenderers = new Set([
    'adSlotRenderer', 'displayAdRenderer', 'inFeedAdLayoutRenderer',
    'promotedSparklesWebRenderer', 'promotedSparklesTextSearchRenderer',
    'promotedVideoRenderer', 'compactPromotedVideoRenderer',
    'actionCompanionAdRenderer', 'companionAdRenderer',
    'playerLegacyDesktopWatchAdsRenderer', 'adsEngagementPanelContentRenderer',
    'mastheadAdRenderer', 'mealbarPromoRenderer', 'premiumUpsellRenderer',
  ])
  const isAd = (value) => value && typeof value === 'object' && Object.keys(value).some((key) => adRenderers.has(key))
  const stripPlayerAds = (value, depth = 0, seen = new WeakSet()) => {
    if (!value || typeof value !== 'object' || depth > 40 || seen.has(value)) return value
    seen.add(value)
    try {
      if (Array.isArray(value)) {
        for (let i = value.length - 1; i >= 0; i--) {
          if (isAd(value[i])) value.splice(i, 1)
          else stripPlayerAds(value[i], depth + 1, seen)
        }
        return value
      }
      for (const key of Object.keys(value)) {
        if (adFields.has(key) || adRenderers.has(key)) delete value[key]
        else if (value[key] && typeof value[key] === 'object') stripPlayerAds(value[key], depth + 1, seen)
        else if (['playerResponse', 'player_response', 'raw_player_response'].includes(key) && typeof value[key] === 'string') {
          value[key] = stripResponseText(value[key])
        }
      }
    } catch {
      // Preserve frozen or unexpected responses.
    }
    return value
  }
  const isPlayerResponseUrl = (url) => {
    try {
      const parsed = new URL(String(url), location.href)
      return /(^|\.)(?:youtube\.com|youtube-nocookie\.com)$/i.test(parsed.hostname) &&
        /^(?:\/youtubei\/v1\/(?:player|next|browse|reel\/reel_item_watch)|\/get_watch)(?:\/|$)/i.test(parsed.pathname)
    } catch {
      return false
    }
  }
  const stripResponseText = (text) => {
    if (typeof text !== 'string') return text
    const prefix = text.match(/^\)\]\}'(?:,)?\s*/)?.[0] ?? ''
    try {
      const data = parse(text.slice(prefix.length))
      const before = stringify(data)
      const after = stringify(stripPlayerAds(data))
      return before === after ? text : prefix + after
    } catch {
      return text
    }
  }
  for (const name of ['ytInitialPlayerResponse', 'ytInitialData', 'ytplayer']) {
    try {
      let initial = stripPlayerAds(window[name])
      Object.defineProperty(window, name, {
        configurable: true,
        get: () => initial,
        set: (value) => { initial = stripPlayerAds(value) },
      })
    } catch {
      // YouTube may have defined a non-configurable field already.
    }
  }
  // Covers JSON.parse bootstrap paths and SPA payloads that bypass global setters.
  // Limit this hook to recognizable YouTube response envelopes.
  try {
    JSON.parse = function () {
      const value = parse.apply(this, arguments)
      if (value && typeof value === 'object' &&
        ((value.videoDetails && (value.playabilityStatus || value.streamingData)) ||
         (value.responseContext && (value.contents || value.playerResponse || value.onResponseReceivedActions)))) {
        return stripPlayerAds(value)
      }
      return value
    }
  } catch {
    // Preserve native parsing when wrapping is unsupported.
  }
  try {
    const originalFetch = window.fetch
    window.fetch = function (input) {
      const url = typeof input === 'string' ? input : input?.url || String(input)
      const promise = originalFetch.apply(this, arguments)
      if (!isPlayerResponseUrl(url)) return promise
      return promise.then(async (response) => {
        if (!response.ok && response.status !== 200) return response
        try {
          const body = await response.clone().text()
          const filteredBody = stripResponseText(body)
          if (filteredBody === body) return response
          const headers = new Headers(response.headers)
          for (const name of ['content-encoding', 'content-length', 'transfer-encoding']) headers.delete(name)
          const filtered = new Response(filteredBody, { status: response.status, statusText: response.statusText, headers })
          // Consumers sometimes depend on these otherwise-lost response properties.
          for (const name of ['url', 'redirected', 'type']) {
            Object.defineProperty(filtered, name, { value: response[name] })
          }
          return filtered
        } catch {
          return response
        }
      })
    }
  } catch {
    // Keep native fetch when wrapping is unsupported.
  }
  try {
    const proto = XMLHttpRequest.prototype
    const open = proto.open
    const send = proto.send
    const response = Object.getOwnPropertyDescriptor(proto, 'response')?.get
    const text = Object.getOwnPropertyDescriptor(proto, 'responseText')?.get
    const requests = new WeakSet()
    proto.open = function () {
      // XHR objects may be reused for unrelated requests.
      requests.delete(this)
      if (isPlayerResponseUrl(arguments[1])) requests.add(this)
      return open.apply(this, arguments)
    }
    proto.send = function () {
      try {
        if (response) Object.defineProperty(this, 'response', {
          configurable: true,
          get() {
            const value = response.call(this)
            return !requests.has(this) ? value : typeof value === 'string' ? stripResponseText(value) : stripPlayerAds(value)
          },
        })
        if (text) Object.defineProperty(this, 'responseText', {
          configurable: true,
          get() {
            const value = text.call(this)
            return requests.has(this) ? stripResponseText(value) : value
          },
        })
      } catch {
        // Preserve native response behavior.
      }
      return send.apply(this, arguments)
    }
  } catch {
    // Keep native XHR when wrapping is unsupported.
  }

  // YouTube attaches anti-adblock attestation markers to its own outbound
  // player/comment requests once it suspects filtering. Mirror the current
  // uBO inbound edits so those requests keep the expected client metadata.
  const UA_MARKER_RE = /channel|oaeb|eafg|yaf4/
  const reloadXhrReferer = (value) =>
    typeof value === 'string' && !value.endsWith('#reloadxhr') ? `${value}#reloadxhr` : value
  const needsOutboundEdit = (value) => {
    if (!value || typeof value !== 'object') return false
    try {
      return Boolean(
        value.attestationRequest ||
        value.createCommentParams ||
        value.serializedThirdPartyEmbedConfig ||
        value.context?.thirdParty?.embeddedPlayerContext,
      )
    } catch {
      return false
    }
  }
  const editOutboundJson = (value) => {
    if (!needsOutboundEdit(value)) return value
    let clone
    try {
      clone = typeof structuredClone === 'function' ? structuredClone(value) : parse(stringify(value))
    } catch {
      try { clone = parse(stringify(value)) } catch { return value }
    }
    if (!clone || typeof clone !== 'object') return value
    try {
      const context = clone.context
      const client = context?.client
      const ua = typeof client?.userAgent === 'string' ? client.userAgent : ''
      const playback = clone.playbackContext?.contentPlaybackContext
      if (clone.attestationRequest) {
        if (ua.includes('channel') && client?.clientName === 'WEB') client.clientScreen = 'CHANNEL'
        if (ua.includes('oaeb')) clone.params = 'oAEBogYBLg'
        if (ua.includes('eafg')) clone.params = 'eAFgAQ'
        if (UA_MARKER_RE.test(ua) && typeof playback?.referer === 'string') {
          playback.referer = reloadXhrReferer(playback.referer)
        }
      }
      if (clone.createCommentParams && ua) {
        client.userAgent = ua.replace(/; (?:channel|oaeb|eafg|yaf4)\b/, '')
      }
      if (clone.serializedThirdPartyEmbedConfig) {
        if (ua.includes('channel') && client?.clientName === 'WEB_EMBEDDED_PLAYER') client.clientScreen = 'CHANNEL'
        if (ua.includes('eafg')) clone.params = 'eAFgAQ'
      }
      if (context?.thirdParty?.embeddedPlayerContext && /channel|eafg|yaf4/.test(ua) &&
          typeof playback?.referer === 'string') {
        playback.referer = reloadXhrReferer(playback.referer)
      }
    } catch {
      // Preserve the original payload if the expected shape is unavailable.
    }
    return clone
  }
  try {
    JSON.stringify = function (value) {
      const edited = editOutboundJson(value)
      if (edited === value) return stringify.apply(this, arguments)
      const args = Array.prototype.slice.call(arguments)
      args[0] = edited
      return stringify.apply(this, args)
    }
  } catch {
    // Keep native stringify when wrapping is unsupported.
  }

  // Current YouTube anti-adblock detection uses attestation payloads, an
  // `onAbnormalityDetected` callback, and a fake-buffering (0x0 / 0.00 s)
  // state before playback. Neutralize those signals and recover playback by
  // cycling the client user-agent markers, matching uBO's active fixes.
  const installYoutubeAbnormalityBypass = () => {
    if (typeof document === 'undefined' || !document || typeof location === 'undefined') return
    const initialSuffixes = /^https:\/\/www\.youtube\.com\/embed\//.test(location.href)
      ? ['channel', 'eafg']
      : ['channel', 'oaeb', 'eafg']
    let activeSuffixes = initialSuffixes.slice()
    let reloadPending = false
    let checkingBuffering = false
    let originalUserAgent
    let initialized = false
    const playerState = () => {
      let player = null
      try { player = document.getElementById('movie_player') } catch { /* ignore */ }
      return {
        player,
        response: player?.getPlayerResponse?.(),
        stats: player?.getStatsForNerds?.(),
        progress: player?.getProgressState?.(),
        buffer: player?.getPlayerStateObject?.()?.isBuffering,
      }
    }
    const fakeBuffering = (buffer, stats, suffixes) =>
      Boolean(buffer && stats?.buffer_health_seconds === '0.00 s' &&
        stats?.resolution === '0x0' && suffixes.length > 0)
    const setUserAgentSuffix = (suffix) => {
      try {
        const client = window.ytcfg?.data_?.INNERTUBE_CONTEXT?.client
        if (!client) return
        if (typeof originalUserAgent !== 'string') originalUserAgent = client.userAgent
        if (typeof originalUserAgent !== 'string') return
        if (!suffix) {
          client.userAgent = originalUserAgent
          return
        }
        const base = originalUserAgent.match?.(/Mozilla\/5\.0 \([^)]+/)?.[0]
        client.userAgent = base ? originalUserAgent.replace(base, `${base}; ${suffix}`) : originalUserAgent
      } catch {
        // Ignore unexpected ytcfg shapes.
      }
    }
    const noteFakeBufferingSignal = () => {
      if (checkingBuffering) return
      checkingBuffering = true
      try {
        const { player, response, stats, buffer } = playerState()
        if (!reloadPending && player && fakeBuffering(buffer, stats, activeSuffixes)) {
          if (response?.playbackTracking?.videostatsPlaybackUrl?.baseUrl?.includes?.('reloadxhr')) {
            activeSuffixes = activeSuffixes.slice(1)
          }
          reloadPending = true
        }
      } catch {
        // Ignore unexpected player state.
      } finally {
        checkingBuffering = false
      }
    }
    const recoverPlayback = () => {
      const { player, response, stats, progress, buffer } = playerState()
      if (!player || !(location.href.includes('/watch?') || location.href.includes('/embed/'))) {
        activeSuffixes = initialSuffixes.slice()
        return
      }
      try {
        const stillLoading = progress && progress.duration > 0 &&
          (progress.loaded < progress.duration || progress.duration - progress.current > 1)
        if (!(stillLoading || response?.videoDetails?.isLive)) return
        if (stats && !stats?.debug_info?.startsWith?.('SSAP, AD')) {
          const params = new URLSearchParams(location.search)
          const videoId = response?.videoDetails?.videoId
          const startSeconds = response?.playerConfig?.playbackStartConfig?.startSeconds ||
            parseInt(params.get('t'), 10) || 0
          const errorScreen = response?.playabilityStatus?.errorScreen
          const message = stringify(
            errorScreen?.playerErrorMessageRenderer?.subreason?.runs ||
            errorScreen?.playerInterstitialRenderer?.content?.interstitialViewModel?.description?.commandRuns,
          )
          if (response?.playabilityStatus?.status === 'UNPLAYABLE' &&
              !errorScreen?.playerErrorMessageRenderer?.playerCaptchaViewModel &&
              message?.includes?.('WEB_PAGE_TYPE_UNKNOWN') &&
              message?.includes?.('https://support.google.com/youtube/answer/3037019')) {
            activeSuffixes = activeSuffixes.slice(1)
            if (activeSuffixes.length > 0) setUserAgentSuffix(activeSuffixes[0])
            else setUserAgentSuffix('')
            reloadPending = false
            player.loadVideoById?.(videoId, startSeconds)
          } else if (activeSuffixes.length === 0) {
            reloadPending = false
            setUserAgentSuffix('')
          } else if (fakeBuffering(buffer, stats, activeSuffixes) && reloadPending) {
            setUserAgentSuffix(activeSuffixes[0])
            reloadPending = false
            player.loadVideoById?.(videoId, startSeconds)
          } else if (!reloadPending && progress.current - startSeconds > 0.1 &&
                     progress.current - startSeconds < 5 && location.href.includes('&list=') &&
                     player.getPlaylistId?.() === null) {
            const manager = document.querySelector('yt-playlist-manager')
            const data = manager?.getPlaylistData?.()
            if (data) {
              manager.setPlaylistData?.(data)
              manager.setPlayerPlaybackControlData?.({ playlistPanelRenderer: data })
            }
          }
          return
        }
        if (stats && progress.duration > 0) player.seekTo?.(progress.duration)
      } catch {
        // Preserve the player when state shapes change.
      }
    }
    const initializeRecovery = () => {
      if (initialized) return
      initialized = true
      try { recoverPlayback() } catch { /* ignore */ }
      try {
        if (typeof MutationObserver === 'function') {
          new MutationObserver(recoverPlayback).observe(document, { childList: true, subtree: true })
        }
      } catch {
        // Keep playback recovery available without the observer.
      }
    }
    try {
      if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initializeRecovery)
      else initializeRecovery()
    } catch {
      // Ignore restricted document objects.
    }
    try {
      const proto = window.Map?.prototype
      if (proto && typeof proto.has === 'function' && typeof Proxy === 'function') {
        proto.has = new Proxy(proto.has, {
          apply(target, thisArg, args) {
            try {
              if (args?.[0] === 'onSnackbarMessage' && !reloadPending) noteFakeBufferingSignal()
            } catch {
              // Ignore unexpected calls.
            }
            return Reflect.apply(target, thisArg, args)
          },
        })
      }
    } catch {
      // Keep native Map when wrapping is unsupported.
    }
    try {
      const proto = window.Array?.prototype
      if (proto && typeof proto.push === 'function' && typeof Proxy === 'function') {
        proto.push = new Proxy(proto.push, {
          apply(target, thisArg, args) {
            const first = args?.[0]
            try {
              if (first && typeof first === 'object' &&
                  first.constructor?.name === 'Uint8Array' &&
                  first.buffer?.byteLength === first.length &&
                  (first.length === 104 || first.length === 105)) {
                noteFakeBufferingSignal()
              }
            } catch {
              // Ignore non-array-like values.
            }
            return Reflect.apply(target, thisArg, args)
          },
        })
      }
    } catch {
      // Keep native Array when wrapping is unsupported.
    }
    try {
      const proto = window.Promise?.prototype
      if (proto && typeof proto.then === 'function' && typeof Proxy === 'function') {
        proto.then = new Proxy(proto.then, {
          apply(target, thisArg, args) {
            try {
              const handler = args?.[0]
              if (typeof handler === 'function' && handler.toString().includes('onAbnormalityDetected')) {
                args[0] = function () {}
              }
            } catch {
              // Ignore unusual callable proxies.
            }
            return Reflect.apply(target, thisArg, args)
          },
        })
      }
    } catch {
      // Keep native Promise when wrapping is unsupported.
    }
    // Speed up YouTube's 17-second native callback timer used by its
    // server-side ad/anti-adblock checks, as current uBO quick fixes do.
    if (/(^|\.)www\.youtube\.com$/i.test(location.hostname)) {
      try {
        const nativeSetTimeout = window.setTimeout
        if (typeof nativeSetTimeout === 'function' && typeof Proxy === 'function') {
          window.setTimeout = new Proxy(nativeSetTimeout, {
            apply(target, thisArg, args) {
              try {
                if (args?.[1] === 17000 && String(args[0]).includes('[native code]')) {
                  args = Array.prototype.slice.call(args)
                  args[1] = 17
                }
              } catch {
                // Ignore unusual argument shapes.
              }
              return Reflect.apply(target, thisArg, args)
            },
          })
        }
      } catch {
        // Keep native setTimeout when wrapping is unsupported.
      }
    }
    // YouTube can grab a clean fetch from a freshly appended same-origin
    // iframe. Keep those embedded contexts routed through the page wrapper.
    try {
      if (typeof Node === 'function' && typeof Element === 'function' &&
          typeof DocumentFragment === 'function' && typeof window.fetch === 'function' &&
          typeof Node.prototype.appendChild === 'function') {
        const originalAppendChild = Node.prototype.appendChild
        Node.prototype.appendChild = function (node) {
          const embedded = new Set()
          try {
            if (node instanceof Element) {
              if (node.matches?.('iframe,frame,object')) embedded.add(node)
              for (const el of node.querySelectorAll?.('iframe,frame,object') || []) embedded.add(el)
            } else if (node instanceof DocumentFragment) {
              for (const el of node.querySelectorAll?.('iframe,frame,object') || []) embedded.add(el)
            }
          } catch {
            // Treat unrecognized nodes as plain children.
          }
          const result = originalAppendChild.apply(this, arguments)
          for (const frame of embedded) {
            try {
              const contentWindow = frame.contentWindow
              if (!contentWindow || `${contentWindow}` !== '[object Window]') continue
              let href
              try { href = contentWindow.location.href } catch { continue }
              if (href !== 'about:blank' && href !== location.href) continue
              contentWindow.fetch = window.fetch
            } catch {
              // Cross-origin or detached frames stay untouched.
            }
          }
          return result
        }
      }
    } catch {
      // Keep native DOM methods when wrapping is unsupported.
    }
  }
  try {
    installYoutubeAbnormalityBypass()
  } catch {
    // Preserve native YouTube functionality on unexpected page states.
  }
})()
