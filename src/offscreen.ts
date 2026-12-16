import { env, pipeline, RawImage } from '@huggingface/transformers'
import { AI_IMAGE_MODEL, AI_IMAGE_MODEL_LABEL, AI_IMAGE_MODEL_REVISION } from './shared/image.ts'

env.allowLocalModels = false
env.useBrowserCache = true
env.useWasmCache = false
if (env.backends?.onnx?.wasm) {
  env.backends.onnx.wasm.wasmPaths = {
    mjs: chrome.runtime.getURL('ort/ort-wasm-simd-threaded.mjs'),
    wasm: chrome.runtime.getURL('ort/ort-wasm-simd-threaded.wasm'),
  } as unknown as string
  env.backends.onnx.wasm.numThreads = 1
  env.backends.onnx.wasm.proxy = false
}

function isHttpRequest(request: string | Request): boolean {
  const url = typeof request === 'string' ? request : request.url
  return /^https?:/i.test(url)
}

// Cache downloaded model files, but never chrome-extension:// assets: the
// Cache API rejects that scheme and it surfaced as a console error.
async function configureModelCache(): Promise<void> {
  if (typeof caches === 'undefined') return
  try {
    const cache = await caches.open('nova-transformers-cache')
    env.useBrowserCache = false
    env.useCustomCache = true
    env.customCache = {
      match: (request) => (isHttpRequest(request) ? cache.match(request) : Promise.resolve(undefined)),
      put: (request, response) => (isHttpRequest(request) ? cache.put(request, response) : Promise.resolve()),
    }
  } catch {
    env.useBrowserCache = true
  }
}

type ClassificationItem = { label: string; score: number }
type ClassifierFn = (input: RawImage, options?: { top_k?: number }) => Promise<ClassificationItem[]>

let classifierPromise: Promise<ClassifierFn> | null = null

async function getClassifier(): Promise<ClassifierFn> {
  if (!classifierPromise) {
    await configureModelCache()
    classifierPromise = pipeline('image-classification', AI_IMAGE_MODEL, {
      revision: AI_IMAGE_MODEL_REVISION,
      dtype: 'fp16',
      device: 'wasm',
    }) as Promise<ClassifierFn>
  }
  return classifierPromise
}

chrome.runtime.onMessage.addListener((message: unknown, _sender, sendResponse) => {
  if (typeof message !== 'object' || message === null || !('type' in message)) return
  const msg = message as { type?: string; imageSource?: string }
  if (msg.type !== 'OFFSCREEN_CLASSIFY_IMAGE' || typeof msg.imageSource !== 'string') return
  const imageSource = msg.imageSource

  void (async () => {
    try {
      const classifier = await getClassifier()
      const image = await RawImage.fromURL(imageSource)
      const results = await classifier(image, { top_k: 2 })

      const artificial = results.find((item) => /\b(?:artificial|ai|fake|generated)\b/i.test(item.label))
      const human = results.find((item) => /\b(?:human|real)\b/i.test(item.label))
      if (!artificial && !human) {
        throw new Error('The local image model returned unrecognized class labels.')
      }

      const artificialScore = artificial?.score ?? 1 - (human?.score ?? 0)
      const humanScore = human?.score ?? 1 - artificialScore
      if (
        !Number.isFinite(artificialScore) ||
        !Number.isFinite(humanScore) ||
        artificialScore < 0 ||
        artificialScore > 1 ||
        humanScore < 0 ||
        humanScore > 1
      ) {
        throw new Error('The local image model returned invalid confidence scores.')
      }

      sendResponse({
        ok: true,
        artificialScore,
        humanScore,
        modelName: `${AI_IMAGE_MODEL_LABEL} (ONNX)`,
      })
    } catch (error) {
      classifierPromise = null
      sendResponse({
        ok: false,
        error: error instanceof Error ? error.message : 'Offscreen AI model inference failed.',
      })
    }
  })()

  return true
})
