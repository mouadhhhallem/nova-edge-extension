import { env, pipeline } from '@huggingface/transformers'
import {
  AI_IMAGE_MODEL,
  AI_IMAGE_MODEL_REVISION,
  classifyAiScore,
  ALLOWED_IMAGE_TYPES,
  MAX_IMAGE_BYTES,
  MAX_IMAGE_DATA_URL_LENGTH,
} from './shared/image.ts'
import type { ImageScanReply, ImageScanResult } from './shared/types.ts'

type Classifier = Awaited<ReturnType<typeof pipeline<'image-classification'>>>
const MAX_SCREENSHOT_DATA_URL_LENGTH = 30 * 1024 * 1024
type CropRect = {
  left: number
  top: number
  width: number
  height: number
  viewportWidth: number
  viewportHeight: number
  topLevel: boolean
}

let classifierPromise: Promise<Classifier> | undefined

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'The local image detector could not complete.'
}

function isImageRequest(value: unknown): value is { type: 'CLASSIFY_IMAGE'; dataUrl: string } {
  if (typeof value !== 'object' || value === null || !('type' in value) || !('dataUrl' in value)) {
    return false
  }
  const request = value as { type?: unknown; dataUrl?: unknown }
  return request.type === 'CLASSIFY_IMAGE' && typeof request.dataUrl === 'string'
}

function isVisibleCropRequest(value: unknown): value is { type: 'CLASSIFY_VISIBLE_CROP'; dataUrl: string; rect: CropRect } {
  if (typeof value !== 'object' || value === null || !('type' in value) || !('dataUrl' in value) || !('rect' in value)) {
    return false
  }
  const request = value as { type?: unknown; dataUrl?: unknown; rect?: unknown }
  if (
    request.type !== 'CLASSIFY_VISIBLE_CROP' ||
    typeof request.dataUrl !== 'string' ||
    request.dataUrl.length > MAX_SCREENSHOT_DATA_URL_LENGTH
  ) {
    return false
  }
  const rect = request.rect
  if (typeof rect !== 'object' || rect === null) return false
  const candidate = rect as Record<string, unknown>
  return (
    ['left', 'top', 'width', 'height', 'viewportWidth', 'viewportHeight'].every(
      (key) => typeof candidate[key] === 'number' && Number.isFinite(candidate[key]),
    ) &&
    typeof candidate.topLevel === 'boolean'
  )
}

async function getClassifier(): Promise<Classifier> {
  if (!classifierPromise) {
    env.allowLocalModels = false
    env.allowRemoteModels = true
    env.useBrowserCache = true
    env.useWasmCache = false
    classifierPromise = pipeline('image-classification', AI_IMAGE_MODEL, {
      revision: AI_IMAGE_MODEL_REVISION,
      dtype: 'q4',
      device: 'wasm',
    }).catch((error: unknown) => {
      classifierPromise = undefined
      throw error
    })
  }
  return classifierPromise
}

async function classifyBlob(image: Blob): Promise<ImageScanResult> {
  if (!ALLOWED_IMAGE_TYPES.has(image.type) || image.size === 0 || image.size > MAX_IMAGE_BYTES) {
    throw new Error('The image data is invalid or too large.')
  }
  const classifier = await getClassifier()
  const predictions = await classifier(image, { top_k: null })
  const fakePrediction = predictions.find((prediction) => /fake|ai[-\s]?generated|synthetic/i.test(prediction.label))
  if (!fakePrediction) {
    throw new Error('The image model returned an unknown label set.')
  }

  return classifyAiScore(fakePrediction.score)
}

async function classifyImage(dataUrl: string): Promise<ImageScanResult> {
  const header = /^data:(image\/(?:jpeg|png|webp));base64,/i.exec(dataUrl)
  const mimeType = header?.[1]
  if (dataUrl.length > MAX_IMAGE_DATA_URL_LENGTH || !mimeType || !header) {
    throw new Error('The image data is invalid or too large.')
  }

  const encoded = dataUrl.slice(header[0].length)
  const binary = atob(encoded)
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0))
  const image = new Blob([bytes], { type: mimeType })
  return classifyBlob(image)
}

async function classifyVisibleCrop(dataUrl: string, rect: CropRect): Promise<ImageScanResult> {
  const header = /^data:image\/png;base64,/i.exec(dataUrl)
  if (!header || !rect.topLevel || rect.left < 0 || rect.top < 0 || rect.width <= 0 || rect.height <= 0) {
    throw new Error('The selected media area could not be captured safely.')
  }

  const binary = atob(dataUrl.slice(header[0].length))
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0))
  const screenshot = await createImageBitmap(new Blob([bytes], { type: 'image/png' }))
  try {
    const scaleX = screenshot.width / rect.viewportWidth
    const scaleY = screenshot.height / rect.viewportHeight
    const sourceX = Math.floor(rect.left * scaleX)
    const sourceY = Math.floor(rect.top * scaleY)
    const sourceRight = Math.min(screenshot.width, Math.ceil((rect.left + rect.width) * scaleX))
    const sourceBottom = Math.min(screenshot.height, Math.ceil((rect.top + rect.height) * scaleY))
    const sourceWidth = sourceRight - sourceX
    const sourceHeight = sourceBottom - sourceY
    if (sourceWidth <= 0 || sourceHeight <= 0) {
      throw new Error('The selected media is outside the visible browser area.')
    }

    const outputScale = Math.min(1, 1024 / Math.max(sourceWidth, sourceHeight))
    const outputWidth = Math.max(1, Math.round(sourceWidth * outputScale))
    const outputHeight = Math.max(1, Math.round(sourceHeight * outputScale))
    const canvas = new OffscreenCanvas(outputWidth, outputHeight)
    const context = canvas.getContext('2d')
    if (!context) throw new Error('The selected media could not be cropped.')
    context.drawImage(
      screenshot,
      sourceX,
      sourceY,
      sourceWidth,
      sourceHeight,
      0,
      0,
      outputWidth,
      outputHeight,
    )
    return classifyBlob(await canvas.convertToBlob({ type: 'image/png' }))
  } finally {
    screenshot.close()
  }
}

chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return
  const task = isImageRequest(message)
    ? classifyImage(message.dataUrl)
    : isVisibleCropRequest(message)
      ? classifyVisibleCrop(message.dataUrl, message.rect)
      : null
  if (!task) return

  void task
    .then((result) => {
      const reply: ImageScanReply = { ok: true, result }
      sendResponse(reply)
    })
    .catch((error: unknown) => {
      sendResponse({ ok: false, error: errorMessage(error) } satisfies ImageScanReply)
    })

  return true
})
