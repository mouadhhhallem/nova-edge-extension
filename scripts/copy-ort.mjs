import { copyFileSync, existsSync, mkdirSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const ortOut = path.join(root, 'dist', 'ort')
mkdirSync(ortOut, { recursive: true })

const ortDist = path.join(root, 'node_modules', 'onnxruntime-web', 'dist')

for (const name of ['ort-wasm-simd-threaded.mjs', 'ort-wasm-simd-threaded.wasm']) {
  const src = path.join(ortDist, name)
  if (!existsSync(src)) {
    throw new Error(`Missing ONNX Runtime file: ${src}`)
  }
  copyFileSync(src, path.join(ortOut, name))
}

console.log('Copied local ONNX Runtime WASM assets to dist/ort/')
