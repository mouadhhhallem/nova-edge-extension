// MAIN-world privacy hardening. This file has no extension APIs, so it keeps
// working even if the extension is reloaded while a tab stays open.
;(() => {
  // Global Privacy Control: tells sites not to sell or share this browsing data.
  try {
    if (navigator.globalPrivacyControl !== true) {
      Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', {
        get: () => true,
        configurable: true,
      })
    }
  } catch {
    // Ignore unsupported browsers.
  }

  // Block tracker beacons. sendBeacon cannot be observed by the page, so the
  // safest privacy option is to stop beacon delivery entirely.
  try {
    if (navigator.sendBeacon) {
      navigator.sendBeacon = () => false
    }
  } catch {
    // Ignore.
  }

  // Canvas fingerprinting: only perturb canvases that are not attached to the
  // page, which is how fingerprinting libraries usually draw their probes.
  try {
    const originalGetImageData = CanvasRenderingContext2D.prototype.getImageData
    CanvasRenderingContext2D.prototype.getImageData = function (...args) {
      const result = originalGetImageData.apply(this, args)
      try {
        if (!this.canvas.isConnected && result?.data?.length) {
          for (let i = 0; i < result.data.length; i += 257) {
            result.data[i] = (result.data[i] + (i % 3) + 1) & 0xff
          }
        }
      } catch {
        // Ignore.
      }
      return result
    }

    const originalToDataURL = HTMLCanvasElement.prototype.toDataURL
    HTMLCanvasElement.prototype.toDataURL = function (...args) {
      try {
        if (!this.isConnected) {
          const ctx = this.getContext('2d')
          if (ctx) {
            const x = this.width > 2 ? (this.width >> 1) : 0
            const y = this.height > 2 ? (this.height >> 1) : 0
            ctx.save()
            ctx.globalAlpha = 0.01
            ctx.fillStyle = '#f0f'
            ctx.fillRect(x, y, 1, 1)
            ctx.restore()
          }
        }
      } catch {
        // Ignore.
      }
      return originalToDataURL.apply(this, args)
    }
  } catch {
    // Ignore.
  }

  // Audio fingerprinting: perturb analyser output of offline audio graphs.
  try {
    const OfflineCtor = typeof OfflineAudioContext !== 'undefined' ? OfflineAudioContext : null
    if (OfflineCtor) {
      const originalFloat = AnalyserNode.prototype.getFloatFrequencyData
      AnalyserNode.prototype.getFloatFrequencyData = function (array) {
        originalFloat.call(this, array)
        try {
          if (this.context instanceof OfflineCtor) {
            for (let i = 0; i < array.length; i += 31) array[i] += 1e-6
          }
        } catch {
          // Ignore.
        }
      }

      const originalByte = AnalyserNode.prototype.getByteFrequencyData
      AnalyserNode.prototype.getByteFrequencyData = function (array) {
        originalByte.call(this, array)
        try {
          if (this.context instanceof OfflineCtor) {
            for (let i = 0; i < array.length; i += 31) array[i] = (array[i] + 1) & 0xff
          }
        } catch {
          // Ignore.
        }
      }
    }
  } catch {
    // Ignore.
  }

  // AudioBuffer readback: add inaudible deterministic noise once per buffer.
  try {
    const originalGetChannelData = AudioBuffer.prototype.getChannelData
    const noised = new WeakSet()
    AudioBuffer.prototype.getChannelData = function (channel) {
      const data = originalGetChannelData.call(this, channel)
      try {
        if (data?.length && !noised.has(this)) {
          noised.add(this)
          for (let i = 0; i < data.length; i += 97) data[i] += ((i % 5) - 2) * 1e-7
        }
      } catch {
        // Ignore.
      }
      return data
    }
  } catch {
    // Ignore.
  }

  // Privacy Sandbox / ad-targeting APIs: remove them when present.
  try {
    const disable = (target, prop) => {
      try {
        if (target && prop in target) {
          Object.defineProperty(target, prop, { value: undefined, configurable: true, writable: true })
        }
      } catch {
        // Ignore.
      }
    }
    if (typeof document !== 'undefined') {
      for (const prop of ['browsingTopics', 'hasPrivateToken', 'hasRedemptionRecord']) disable(document, prop)
    }
    for (const prop of ['joinAdInterestGroup', 'runAdAuction', 'attribution', 'deprecatedReplaceInURN']) {
      disable(navigator, prop)
    }
    for (const prop of ['sharedStorage', 'privateAggregation', 'fence', 'attributionReporting']) {
      disable(window, prop)
    }
    try {
      delete HTMLAnchorElement.prototype.attributionSrc
    } catch {
      // Ignore.
    }
  // YouTube: strip ad placement data from the player response so the player
  // never schedules pre-roll, mid-roll or feed ads.
  try {
    if (/(^|\.)youtube\.com$/i.test(location.hostname)) {
      const stripAds = (value) => {
        if (!value || typeof value !== 'object') return value
        try {
          delete value.adPlacements
          delete value.adSlots
          delete value.playerAds
          if (value.playerResponse) stripAds(value.playerResponse)
          if (value.playerConfig && typeof value.playerConfig === 'object') {
            delete value.playerConfig.adConfig
          }
        } catch {
          // Ignore.
        }
        return value
      }

      try {
        let initial
        Object.defineProperty(window, 'ytInitialPlayerResponse', {
          configurable: true,
          get: () => initial,
          set: (value) => {
            initial = stripAds(value)
          },
        })
      } catch {
        // Ignore.
      }

      try {
        const originalFetch = window.fetch
        window.fetch = function (input, init) {
          const url =
            typeof input === 'string'
              ? input
              : input instanceof Request
                ? input.url
                : String(input)
          const promise = originalFetch.apply(this, arguments)
          if (!url.includes('/youtubei/v1/player')) return promise
          return promise.then(async (response) => {
            try {
              const data = stripAds(await response.clone().json())
              return new Response(JSON.stringify(data), {
                status: response.status,
                statusText: response.statusText,
                headers: response.headers,
              })
            } catch {
              return response
            }
          })
        }
      } catch {
        // Ignore.
      }
    }
  } catch {
    // Ignore.
  }
})()
