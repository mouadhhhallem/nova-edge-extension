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
  `
  doc.documentElement.append(style)
  let lastClickedSkip: HTMLElement | null = null
  let currentPlayer: HTMLElement | null = null
  let timer: number | undefined
  let activeVideo: HTMLVideoElement | null = null
  let original: { muted: boolean; rate: number } | undefined
  let seekKey = ''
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
    restore()
    doc.removeEventListener('yt-navigate-finish', attachPlayerObserver)
    style.remove()
  }
}
