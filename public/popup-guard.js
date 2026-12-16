// Installed at document_start in every frame when popup protection is enabled.
;(() => {
  const marker = Symbol.for('nova.popupGuard')
  if (window[marker]) return
  window[marker] = true

  // An active click is not proof of intent: popunder networks hijack real clicks.
  // Native, directly clicked links retain the browser's ordinary navigation.
  const originalOpen = window.open
  window.open = function (url, target) {
    const name = String(target || '_blank').toLowerCase()
    if (name === '_self' || name === '_top' || name === '_parent') {
      return originalOpen.apply(this, arguments)
    }
    return null
  }

  const createsWindow = (el, submitter) => {
    const target = (submitter?.getAttribute('formtarget') ?? el.getAttribute('target') ?? document.querySelector('base[target]')?.getAttribute('target') ?? '').toLowerCase()
    return target && !['_self', '_top', '_parent'].includes(target)
  }
  const stop = (event) => {
    event.preventDefault()
    event.stopImmediatePropagation()
  }
  for (const type of ['click', 'auxclick']) {
    window.addEventListener(type, (event) => {
      const anchor = event.composedPath().find((el) => el instanceof HTMLAnchorElement || el instanceof HTMLAreaElement)
      if (anchor && !event.isTrusted && createsWindow(anchor)) stop(event)
      const button = event.composedPath().find((el) => el instanceof HTMLButtonElement || el instanceof HTMLInputElement)
      if (button?.form && ['submit', 'image'].includes(button.type) && !event.isTrusted && createsWindow(button.form, button)) stop(event)
    }, true)
  }
  window.addEventListener('submit', (event) => {
    // Script-generated submissions must not create new windows either.
    if (event.target instanceof HTMLFormElement && createsWindow(event.target, event.submitter) && !event.isTrusted) stop(event)
  }, true)
  const submit = HTMLFormElement.prototype.submit
  HTMLFormElement.prototype.submit = function () {
    if (!createsWindow(this)) return submit.apply(this, arguments)
  }
  const requestSubmit = HTMLFormElement.prototype.requestSubmit
  if (requestSubmit) HTMLFormElement.prototype.requestSubmit = function (submitter) {
    if (!createsWindow(this, submitter)) return requestSubmit.apply(this, arguments)
  }
})()
