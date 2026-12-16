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
  `
  doc.documentElement.append(style)
  let lastClickedSkip: HTMLElement | null = null
  let currentPlayer: HTMLElement | null = null
  const skipVisibleAd = (): void => {
    if (!currentPlayer?.matches('.ad-showing, .ad-interrupting')) {
      lastClickedSkip = null
      return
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
    doc.removeEventListener('yt-navigate-finish', attachPlayerObserver)
    style.remove()
  }
}
