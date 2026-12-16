import assert from 'node:assert/strict'
import test from 'node:test'
import { buildAiImageScanReport } from './ai-image-detector.ts'

test('detects AI generator metadata signatures like ComfyUI and Midjourney', () => {
  const w = 64
  const h = 64
  const rgba = new Uint8ClampedArray(w * h * 4).fill(140)
  const metaBytes = new TextEncoder().encode('PNG\r\nComfyUI {"class_type":"KSampler","ckpt_name":"flux1.safetensors"}')

  const report = buildAiImageScanReport({
    sourceType: 'image',
    width: 1024,
    height: 1024,
    bytes: metaBytes,
    rgba,
  })

  assert.equal(report.source, 'image')
  assert.ok((report.aiImage?.aiProbability ?? 0) >= 90)
  assert.equal(report.aiImage?.classification, 'ai')
  assert.ok(report.aiImage?.detectedGenerator?.includes('ComfyUI'))
})

test('reports when neural inference fails and the scan falls back to local forensics', () => {
  const report = buildAiImageScanReport({
    sourceType: 'image',
    width: 64,
    height: 64,
    rgba: new Uint8ClampedArray(64 * 64 * 4).fill(128),
    neuralError: 'Model download failed.',
  })

  assert.ok(report.aiImage?.signals.some((signal) => signal.includes('Neural AI model unavailable')))
  assert.ok(report.findings.some((finding) => finding.title.includes('Model download failed')))
  assert.equal(report.aiImage?.metrics.neuralScore, undefined)
})

test('analyzes downscaled pixels while reporting the source image dimensions', () => {
  const width = 32
  const height = 24
  const rgba = new Uint8ClampedArray(width * height * 4)
  for (let i = 0; i < width * height; i++) {
    const offset = i * 4
    rgba[offset] = (i * 17) % 256
    rgba[offset + 1] = (i * 31) % 256
    rgba[offset + 2] = (i * 47) % 256
    rgba[offset + 3] = 255
  }

  const report = buildAiImageScanReport({
    sourceType: 'image',
    width: 1000,
    height: 667,
    pixelWidth: width,
    pixelHeight: height,
    rgba,
  })

  assert.equal(report.aiImage?.dimensions, '1000x667')
  assert.ok(!report.aiImage?.signals.includes('Image too small for high-confidence pixel forensics'))
})

test('pixel forensics scores ultra-smooth synthetic gradients higher AI likelihood than noisy camera grain', () => {
  const w = 64
  const h = 64

  // Synthetic smooth gradient + hyper-saturated colors
  const aiPixels = new Uint8ClampedArray(w * h * 4)
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const idx = (y * w + x) * 4
      aiPixels[idx] = Math.round((x / w) * 255)
      aiPixels[idx + 1] = 20
      aiPixels[idx + 2] = Math.round((y / h) * 255)
      aiPixels[idx + 3] = 255
    }
  }

  // Simulated natural textured photo with camera EXIF & sensor grain
  const realPixels = new Uint8ClampedArray(w * h * 4)
  let seed = 1337
  for (let i = 0; i < w * h; i++) {
    seed = (seed * 1664525 + 1013904223) >>> 0
    const noise = (seed % 42) - 21
    const base = 110 + ((i % 7) * 9)
    const idx = i * 4
    realPixels[idx] = Math.max(0, Math.min(255, base + noise))
    realPixels[idx + 1] = Math.max(0, Math.min(255, base + 4 + ((noise * 3) >> 2)))
    realPixels[idx + 2] = Math.max(0, Math.min(255, base - 5 + (noise >> 1)))
    realPixels[idx + 3] = 255
  }
  const cameraExif = new TextEncoder().encode('Exif Canon EOS R5 ExposureTime 1/250 ISOSpeedRatings 400')

  const aiReport = buildAiImageScanReport({
    sourceType: 'youtube-thumbnail',
    width: 1024,
    height: 1024,
    rgba: aiPixels,
  })
  const realReport = buildAiImageScanReport({
    sourceType: 'image',
    width: 1600,
    height: 1200,
    bytes: cameraExif,
    rgba: realPixels,
  })

  assert.ok(
    (aiReport.aiImage?.aiProbability ?? 0) > (realReport.aiImage?.aiProbability ?? 100),
    `Expected AI score (${aiReport.aiImage?.aiProbability}) > real score (${realReport.aiImage?.aiProbability})`,
  )
  assert.equal(realReport.aiImage?.classification, 'real')
})
