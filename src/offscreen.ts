import { env, pipeline } from '@huggingface/transformers'
import {
  AI_IMAGE_MODEL,
  AI_IMAGE_MODEL_REVISION,
  classifyAiScore,
  MAX_IMAGE_DATA_URL_LENGTH,
} from './shared/image.ts'
import type { ImageScanReply, ImageScanResult } from './shared/types.ts'

type Classifier = Awaited<ReturnType<typeof pipeline<'image-classification'>>>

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

async function getClassifier(): Promise<Classifier> {
  if (!classifierPromise) {
    env.allowLocalModels = false
    env.allowRemoteModels = true
    env.useBrowserCache = true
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
  const classifier = await getClassifier()
  const predictions = await classifier(image, { top_k: null })
  const fakePrediction = predictions.find((prediction) => /fake|ai[-\s]?generated|synthetic/i.test(prediction.label))
  if (!fakePrediction) {
    throw new Error('The image model returned an unknown label set.')
  }

  return classifyAiScore(fakePrediction.score)
}

chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !isImageRequest(message)) return

  void classifyImage(message.dataUrl)
    .then((result) => {
      const reply: ImageScanReply = { ok: true, result }
      sendResponse(reply)
    })
    .catch((error: unknown) => {
      sendResponse({ ok: false, error: errorMessage(error) } satisfies ImageScanReply)
    })

  return true
})
