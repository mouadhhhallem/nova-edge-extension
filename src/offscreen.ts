import { env, pipeline, RawImage } from '@huggingface/transformers'

const MODEL_ID = 'onnx-community/SMOGY-Ai-images-detector-ONNX'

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
type ClassifierFn = (input: RawImage) => Promise<ClassificationItem[]>

let classifierPromise: Promise<ClassifierFn> | null = null

async function getClassifier(): Promise<ClassifierFn> {
  if (!classifierPromise) {
    await configureModelCache()
    classifierPromise = pipeline('image-classification', MODEL_ID, {
      dtype: 'q4',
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
      const results = await classifier(image)

      let artificialScore = 0
      let humanScore = 0
      for (const item of results) {
        const lower = item.label.toLowerCase()
        if (lower.includes('artif') || lower.includes('ai') || lower.includes('fake')) {
          artificialScore = item.score
        } else if (lower.includes('human') || lower.includes('real')) {
          humanScore = item.score
        }
      }

      if (artificialScore === 0 && humanScore > 0) artificialScore = Math.max(0, 1 - humanScore)
      if (humanScore === 0 && artificialScore > 0) humanScore = Math.max(0, 1 - artificialScore)

      sendResponse({
        ok: true,
        artificialScore,
        humanScore,
        modelName: 'SMOGY Swin Vision Transformer (ONNX)',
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
