// YouTube-only MAIN-world response filtering, installed only with ad blocking on.
;(() => {
  if (!/(^|\.)(?:youtube\.com|youtube-nocookie\.com)$/i.test(location.hostname)) return
  const marker = Symbol.for('nova.youtubeAds')
  if (window[marker]) return
  window[marker] = true

  const parse = JSON.parse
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
      const before = JSON.stringify(data)
      const after = JSON.stringify(stripPlayerAds(data))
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
})()
