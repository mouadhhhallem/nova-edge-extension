import './popup.css'
import { validateImageFile } from './shared/image.ts'
import { labelForSeverity, toneForSeverity } from './shared/severity.ts'
import type { ImageScanReply, ScanReply, ScanReport } from './shared/types.ts'

const scanButton = document.querySelector<HTMLButtonElement>('#scan-page')
const statusElement = document.querySelector<HTMLElement>('#status')
const summaryElement = document.querySelector<HTMLElement>('#summary')
const findingsElement = document.querySelector<HTMLUListElement>('#findings')
const warningElement = document.querySelector<HTMLElement>('#warning')
const statusPill = document.querySelector<HTMLElement>('#status-pill')
const dots = [...document.querySelectorAll<HTMLElement>('.dot')]
const imageInput = document.querySelector<HTMLInputElement>('#image-file')
const imagePreview = document.querySelector<HTMLImageElement>('#image-preview')
const imageScanButton = document.querySelector<HTMLButtonElement>('#scan-image')
const imageStatus = document.querySelector<HTMLElement>('#image-status')

function isScanReply(value: unknown): value is ScanReply {
  if (typeof value !== 'object' || value === null || !('ok' in value)) return false
  const reply = value as {
    ok?: unknown
    report?: { severity?: unknown; verdict?: unknown; summary?: unknown; findings?: unknown }
    error?: unknown
    warning?: unknown
  }
  if (reply.ok === false) return typeof reply.error === 'string'
  return (
    reply.ok === true &&
    typeof reply.report?.severity === 'string' &&
    typeof reply.report.verdict === 'string' &&
    typeof reply.report.summary === 'string' &&
    Array.isArray(reply.report.findings) &&
    (reply.warning === undefined || typeof reply.warning === 'string')
  )
}

function isImageScanReply(value: unknown): value is ImageScanReply {
  if (typeof value !== 'object' || value === null || !('ok' in value)) return false
  const reply = value as {
    ok?: unknown
    result?: { verdict?: unknown; aiScore?: unknown }
    error?: unknown
  }
  if (reply.ok === false) return typeof reply.error === 'string'
  return (
    reply.ok === true &&
    typeof reply.result?.verdict === 'string' &&
    ['likely-ai', 'likely-real', 'inconclusive'].includes(reply.result.verdict) &&
    typeof reply.result.aiScore === 'number' &&
    Number.isFinite(reply.result.aiScore) &&
    reply.result.aiScore >= 0 &&
    reply.result.aiScore <= 1
  )
}

function readAsDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.addEventListener('load', () => {
      if (typeof reader.result === 'string') resolve(reader.result)
      else reject(new Error('The selected image could not be read.'))
    }, { once: true })
    reader.addEventListener('error', () => reject(new Error('The selected image could not be read.')), { once: true })
    reader.readAsDataURL(file)
  })
}

function imageVerdictText(verdict: string): string {
  if (verdict === 'likely-ai') return 'The model leans AI-generated.'
  if (verdict === 'likely-real') return 'The model leans real or camera-captured.'
  return 'The model is inconclusive.'
}

function setTone(tone: string | null, label: string): void {
  dots.forEach((dot) => {
    dot.dataset.active = String(dot.dataset.tone === tone)
  })
  statusPill?.setAttribute('aria-label', label)
}

function renderReport(report: ScanReport): void {
  if (!statusElement || !summaryElement || !findingsElement) return
  statusElement.textContent = labelForSeverity(report.severity)
  summaryElement.textContent = report.summary
  setTone(toneForSeverity(report.severity), labelForSeverity(report.severity))
  findingsElement.replaceChildren()

  if (report.findings.length === 0) {
    const item = document.createElement('li')
    item.textContent = 'No wording or link indicators were found.'
    findingsElement.append(item)
    return
  }

  for (const finding of report.findings.slice(0, 6)) {
    const item = document.createElement('li')
    item.textContent = finding.title
    findingsElement.append(item)
  }
}

function renderError(message: string): void {
  if (!statusElement || !summaryElement || !findingsElement) return
  statusElement.textContent = 'Scan unavailable'
  summaryElement.textContent = message
  setTone('unknown', 'Scan unavailable')
  findingsElement.replaceChildren()
}

scanButton?.addEventListener('click', async () => {
  if (!scanButton || !statusElement || !summaryElement) return
  scanButton.disabled = true
  statusElement.textContent = 'Scanning…'
  summaryElement.textContent = 'NOVA is checking the current page. This can take a moment.'
  warningElement && (warningElement.hidden = true)
  setTone(null, 'Scanning')

  try {
    const rawReply: unknown = await chrome.runtime.sendMessage({ type: 'SCAN_ACTIVE_TAB' })
    if (!isScanReply(rawReply)) throw new Error('NOVA returned an invalid scan response.')
    const reply = rawReply
    if (!reply.ok) throw new Error(reply.error)
    renderReport(reply.report)
    if (reply.warning && warningElement) {
      warningElement.textContent = reply.warning
      warningElement.hidden = false
    }
  } catch (error) {
    renderError(error instanceof Error ? error.message : 'NOVA could not complete the scan.')
  } finally {
    scanButton.disabled = false
  }
})

let selectedImage: File | undefined
let previewUrl: string | undefined

imageInput?.addEventListener('change', async () => {
  selectedImage = imageInput.files?.[0]
  if (previewUrl) URL.revokeObjectURL(previewUrl)
  previewUrl = undefined
  if (imagePreview) {
    imagePreview.hidden = true
    imagePreview.removeAttribute('src')
  }
  if (imageScanButton) imageScanButton.disabled = true

  if (!selectedImage || !imageStatus) {
    if (imageStatus) imageStatus.textContent = 'No image selected.'
    return
  }

  try {
    validateImageFile(selectedImage)
    const bitmap = await createImageBitmap(selectedImage)
    bitmap.close()
    previewUrl = URL.createObjectURL(selectedImage)
    if (imagePreview) {
      imagePreview.src = previewUrl
      imagePreview.hidden = false
    }
    imageStatus.textContent = `${selectedImage.name} is ready. Image size: ${Math.round(selectedImage.size / 1024)} KB.`
    if (imageScanButton) imageScanButton.disabled = false
  } catch (error) {
    selectedImage = undefined
    imageStatus.textContent = error instanceof Error ? error.message : 'This image could not be opened.'
  }
})

imageScanButton?.addEventListener('click', async () => {
  if (!selectedImage || !imageStatus || !imageScanButton) return
  imageScanButton.disabled = true
  imageStatus.textContent = 'Loading the local detector and analyzing this image… The first scan downloads about 57 MB.'

  try {
    validateImageFile(selectedImage)
    const dataUrl = await readAsDataUrl(selectedImage)
    const rawReply: unknown = await chrome.runtime.sendMessage({ type: 'SCAN_IMAGE', dataUrl })
    if (!isImageScanReply(rawReply)) throw new Error('NOVA returned an invalid image-scan response.')
    if (!rawReply.ok) throw new Error(rawReply.error)

    imageStatus.textContent = `${imageVerdictText(rawReply.result.verdict)} Model AI score: ${Math.round(rawReply.result.aiScore * 100)}%. This score is not proof; image classifiers can be wrong.`
  } catch (error) {
    imageStatus.textContent = error instanceof Error ? error.message : 'NOVA could not analyze this image.'
  } finally {
    imageScanButton.disabled = false
  }
})
