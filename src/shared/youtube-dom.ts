export function observeYoutubeAds(doc: Document): () => void {
  const view = doc.defaultView!
  const style = doc.createElement('style')
  style.id = 'nova-youtube-ads'
  style.textContent = `
    #masthead-ad, #player-ads, #panels ytd-ads-engagement-panel-content-renderer,
    ytd-display-ad-renderer, ytd-ad-slot-renderer, ytd-promoted-sparkles-web-renderer,
    ytd-promoted-video-renderer, ytd-in-feed-ad-layout-renderer, ytd-compact-promoted-video-renderer,
    ytd-companion-slot-renderer, ad-slot-renderer,
    ytd-action-companion-ad-renderer, ytd-promoted-sparkles-text-search-renderer,
    .ytp-ad-overlay-container, .ytp-ad-text-overlay, .ytp-ad-image-overlay,
    .ytp-ad-progress-list { display: none !important; }
    #movie_player.ad-showing video, #movie_player.ad-interrupting video {
      visibility: hidden !important;
    }
    ytd-enforcement-message-view-model,
    tp-yt-paper-dialog:has(ytd-enforcement-message-view-model),
    ytd-popup-container ytd-enforcement-message-view-model {
      display: none !important;
    }
    #toast:has(a[href*="support.google.com/youtube/answer/3037019"]),
    ytd-toast:has(a[href*="support.google.com/youtube/answer/3037019"]),
    snackbar-view-model:has(a[href*="support.google.com/youtube/answer/3037019"]),
    .ytSnackbarContainerSnackbarContainer:has(a[href*="support.google.com/youtube/answer/3037019"]) {
      display: none !important;
    }
  `
  doc.documentElement.append(style)
  const ANTI_ADBLOCK_NOTICE_RE =
    /experienc(?:ing|e)\s+(?:playback\s+)?interruptions?|find out why|unterbrechungen|interrupci[oó]n|interrup[cç][aã]o|interruzioni|انقطاع/i
  const ENFORCEMENT_TEXT_RE =
    /ad blockers? (?:violate|are (?:not allowed|prohibited|blocked))|ad block(?:er|ing)? (?:is|are) (?:disabled|not allowed)|ad block(?:er)? detected|disable (?:your )?ad ?block|allow youtube ads/i
  const ANTI_ADBLOCK_LINK = 'support.google.com/youtube/answer/3037019'
  let lastClickedSkip: HTMLElement | null = null
  let currentPlayer: HTMLElement | null = null
  let timer: number | undefined
  let activeVideo: HTMLVideoElement | null = null
  let original: { muted: boolean; rate: number } | undefined
  let seekKey = ''
  const hiddenNodes = new Set<HTMLElement>()
  const previousDisplay = new WeakMap<HTMLElement, { value: string; priority: string }>()
  const hideNode = (el: Element | null): boolean => {
    if (!(el instanceof view.HTMLElement)) return false
    if (!hiddenNodes.has(el)) {
      previousDisplay.set(el, {
        value: el.style.getPropertyValue('display'),
        priority: el.style.getPropertyPriority('display'),
      })
    }
    el.style.setProperty('display', 'none', 'important')
    el.dataset.novaAdblockHidden = 'true'
    hiddenNodes.add(el)
    return true
  }
  const suppressAntiAdblockNotices = (): void => {
    // New bottom-left snackbar (Oct 2026+) and the legacy action toast. Only
    // match the anti-adblock interruption wording or its help link, never
    // ordinary notices such as "Link copied to clipboard".
    for (const notice of doc.querySelectorAll<HTMLElement>('snackbar-view-model, #toast, ytd-toast')) {
      const text = (notice.textContent || '').replace(/\s+/g, ' ').trim()
      const hasHelpLink = Boolean(notice.querySelector(`a[href*="${ANTI_ADBLOCK_LINK}"]`))
      if (!ANTI_ADBLOCK_NOTICE_RE.test(text) && !hasHelpLink) continue
      const container = notice.matches('snackbar-view-model')
        ? notice.closest<HTMLElement>('.ytSnackbarContainerSnackbarContainer, .ytSnackbarContainerOpened') ?? notice
        : notice.id === 'toast'
          ? notice
          : notice.closest<HTMLElement>('#toast, ytd-toast') ?? notice
      hideNode(container)
    }
    // Full-page "Ad blockers violate YouTube's Terms of Service" enforcement.
    let enforcementHidden = false
    for (const banner of doc.querySelectorAll<HTMLElement>('ytd-enforcement-message-view-model')) {
      const dialog = banner.closest<HTMLElement>('tp-yt-paper-dialog, ytd-popup-container [role="dialog"], [role="dialog"]')
      hideNode(dialog ?? banner)
      if (dialog) hideNode(banner)
      enforcementHidden = true
    }
    if (enforcementHidden) {
      const backdrop = doc.querySelector<HTMLElement>('tp-yt-iron-overlay-backdrop.opened')
      if (backdrop) hideNode(backdrop)
    }
    for (const dialog of doc.querySelectorAll<HTMLElement>('tp-yt-paper-dialog, [role="dialog"]')) {
      if (dialog.dataset.novaAdblockHidden === 'true') continue
      const text = (dialog.textContent || '').replace(/\s+/g, ' ').trim()
      if (text.length > 4000 || !ENFORCEMENT_TEXT_RE.test(text)) continue
      if (!/ad ?block/i.test(text) && !dialog.querySelector('ytd-enforcement-message-view-model')) continue
      hideNode(dialog)
      const backdrop = doc.querySelector<HTMLElement>('tp-yt-iron-overlay-backdrop.opened')
      if (backdrop) hideNode(backdrop)
      enforcementHidden = true
    }
    if (enforcementHidden) {
      for (const el of [doc.documentElement, doc.body]) {
        if (!el) continue
        el.style.removeProperty('overflow')
        el.style.removeProperty('pointer-events')
      }
    }
  }
  const NOTICE_CANDIDATE_SELECTOR =
    'snackbar-view-model, ytd-toast, #toast, snackbar-container, ytd-enforcement-message-view-model, tp-yt-paper-dialog, tp-yt-iron-overlay-backdrop'
  const noticeObserver = new view.MutationObserver((mutations) => {
    for (const mutation of mutations) {
      if (mutation.type === 'characterData') {
        if (mutation.target.parentElement?.closest(NOTICE_CANDIDATE_SELECTOR)) {
          suppressAntiAdblockNotices()
          return
        }
        continue
      }
      if (mutation.type === 'attributes') {
        const target = mutation.target instanceof view.Element ? mutation.target : null
        if (target?.matches(NOTICE_CANDIDATE_SELECTOR) || target?.closest(NOTICE_CANDIDATE_SELECTOR)) {
          suppressAntiAdblockNotices()
          return
        }
        continue
      }
      for (const node of mutation.addedNodes) {
        if (node.nodeType === 1 && (node as Element).matches(NOTICE_CANDIDATE_SELECTOR)) {
          suppressAntiAdblockNotices()
          return
        }
        if (node.nodeType === 1 && (node as Element).querySelector(NOTICE_CANDIDATE_SELECTOR)) {
          suppressAntiAdblockNotices()
          return
        }
        if (node.nodeType === 3 && node.parentElement?.closest(NOTICE_CANDIDATE_SELECTOR)) {
          suppressAntiAdblockNotices()
          return
        }
      }
    }
  })
  noticeObserver.observe(doc.documentElement, {
    childList: true, subtree: true, characterData: true,
    attributes: true, attributeFilter: ['class', 'style', 'hidden', 'aria-hidden'],
  })
  suppressAntiAdblockNotices()
  const restore = (): void => {
    view.clearTimeout(timer)
    timer = undefined
    if (activeVideo && original) {
      activeVideo.muted = original.muted
      if (activeVideo.playbackRate === 16) activeVideo.playbackRate = original.rate
    }
    activeVideo = null
    original = undefined
    seekKey = ''
  }
  const skipVisibleAd = (): void => {
    view.clearTimeout(timer)
    timer = undefined
    if (!currentPlayer?.matches('.ad-showing, .ad-interrupting')) {
      lastClickedSkip = null
      restore()
      return
    }
    // Only touch media while YouTube explicitly identifies an advertisement.
    // Recheck while active so unskippable ads and delayed media metadata advance.
    timer = view.setTimeout(skipVisibleAd, 200)
    const video = currentPlayer.querySelector<HTMLVideoElement>('video')
    if (video !== activeVideo) {
      restore()
      activeVideo = video
      if (video) original = { muted: video.muted, rate: video.playbackRate }
      timer = view.setTimeout(skipVisibleAd, 200)
    }
    if (video) {
      video.muted = true
      try {
        video.playbackRate = 16
        const key = `${video.currentSrc}|${video.duration}`
        // A separate, short, seekable ad media resource can be finished directly.
        // Long or live streams retain accelerated playback until Skip is ready.
        if (Number.isFinite(video.duration) && video.duration > 0 && video.duration <= 180 &&
          video.seekable.length && key !== seekKey) {
          const end = Math.min(video.duration, video.seekable.end(video.seekable.length - 1))
          if (end > video.currentTime + 0.1) {
            video.currentTime = Math.max(video.seekable.start(0), end - 0.01)
            seekKey = key
          }
        }
      } catch {
        // A media source can be replaced or non-seekable during an ad transition.
      }
    }
    const skip = currentPlayer.querySelector<HTMLElement>(
      '.ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-skip-ad-button',
    )
    if (!skip || skip.matches(':disabled, [aria-disabled="true"]')) {
      lastClickedSkip = null
      return
    }
    const computed = view.getComputedStyle(skip)
    if (computed.display === 'none' || computed.visibility === 'hidden' || skip.getClientRects().length === 0) {
      lastClickedSkip = null
      return
    }
    if (lastClickedSkip === skip) return
    lastClickedSkip = skip
    skip.click()
  }
  const adObserver = new view.MutationObserver(skipVisibleAd)
  const attachPlayerObserver = (): void => {
    const player = doc.querySelector<HTMLElement>('#movie_player')
    if (player === currentPlayer) return
    restore()
    adObserver.disconnect()
    currentPlayer = player
    lastClickedSkip = null
    if (!player) return
    adObserver.observe(player, {
      attributes: true, attributeFilter: ['class', 'style', 'disabled', 'aria-disabled'], childList: true, subtree: true,
    })
    skipVisibleAd()
  }
  const playerObserver = new view.MutationObserver(attachPlayerObserver)
  playerObserver.observe(doc.documentElement, { childList: true, subtree: true })
  doc.addEventListener('yt-navigate-finish', attachPlayerObserver)
  attachPlayerObserver()
  return () => {
    playerObserver.disconnect()
    adObserver.disconnect()
    noticeObserver.disconnect()
    restore()
    for (const el of hiddenNodes) {
      const previous = previousDisplay.get(el)
      if (previous && previous.value) el.style.setProperty('display', previous.value, previous.priority)
      else el.style.removeProperty('display')
      delete el.dataset.novaAdblockHidden
    }
    hiddenNodes.clear()
    doc.removeEventListener('yt-navigate-finish', attachPlayerObserver)
    style.remove()
  }
}
