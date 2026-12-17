// Cloudpiko's notification lures use a randomized class family, not an ad slot.
// Require the known asset path or the complete fake-CAPTCHA template.
export function findDeceptiveAds(doc: Document): HTMLElement[] {
  const found = new Set<HTMLElement>()
  const family = /(?:^|\s)(pl-[a-f0-9]{32})(?:_|\s|$)/i
  for (const el of doc.querySelectorAll<HTMLElement>('[class*="pl-"]')) {
    const token = el.className.match?.(family)?.[1]
    if (!token || el.matches('html, body, main, article, video')) continue
    const asset = [...el.querySelectorAll('img[src], iframe[src]')].some((node) => {
      try {
        const url = new URL(node.getAttribute('src')!, doc.URL)
        return /(^|\.)cloudpiko\.com$/i.test(url.hostname) && /\/notifications\/utility\/default\/robot\//i.test(url.pathname)
      } catch { return false }
    })
    const text = (el.textContent || '').replace(/\s+/g, ' ')
    const lure = /confirm you are not a robot/i.test(text) && /click the button/i.test(text) &&
      /(?:I'm|I am) not a robot/i.test(text) && Boolean(el.querySelector('a[target="_blank"]'))
    if (!asset && !lure) continue
    let root = el
    while (root.parentElement && !root.parentElement.matches('html, body, main, article') &&
      root.parentElement.className.match?.(family)?.[1] === token) root = root.parentElement
    found.add(root)
  }
  return [...found].filter((el) => ![...found].some((parent) => parent !== el && parent.contains(el)))
}

export function observeDeceptiveAds(doc: Document): () => void {
  const view = doc.defaultView!
  const hidden = new Map<HTMLElement, string | null>()
  let timer: number | undefined
  const inspect = (): void => {
    timer = undefined
    for (const el of findDeceptiveAds(doc)) {
      if (hidden.has(el)) continue
      hidden.set(el, el.getAttribute('style'))
      el.style.setProperty('display', 'none', 'important')
      el.style.setProperty('pointer-events', 'none', 'important')
    }
    for (const el of hidden.keys()) if (!el.isConnected) hidden.delete(el)
  }
  const observer = new view.MutationObserver(() => {
    if (timer === undefined) timer = view.setTimeout(inspect, 50)
  })
  observer.observe(doc, { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'class'] })
  inspect()
  return () => {
    observer.disconnect()
    view.clearTimeout(timer)
    for (const [el, original] of hidden) {
      if (original === null) el.removeAttribute('style')
      else el.setAttribute('style', original)
    }
    hidden.clear()
  }
}
