import type { AiImageMetrics, AiImageReport, ScanReport, Severity } from './types.ts'

type MetadataInspection = {
  aiGeneratorHits: string[]
  c2paDetected: boolean
  cameraExifHits: string[]
  scoreDelta: number
  signals: string[]
}

const AI_METADATA_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp; strong?: boolean }> = [
  { label: 'C2PA / Content Credentials AI Provenance', regex: /trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia|digitalSourceType[^a-z0-9]{0,12}[^"]{0,40}algorithmicMedia/i, strong: true },
  { label: 'ComfyUI Workflow Graph', regex: /"class_type"\s*:\s*"KSampler"|"ckpt_name"|"class_type"\s*:\s*"(?:CheckpointLoader|LoraLoader|VAELoader)|ComfyUI/i, strong: true },
  { label: 'Stable Diffusion / Automatic1111 Parameters', regex: /Steps:\s*\d+,\s*Sampler:|Negative prompt:|CFG scale:/i, strong: true },
  { label: 'AI Generation JSON Parameters', regex: /"negative_prompt"\s*:|"prompt"\s*:\s*"[^"]+"[^}]{0,500}"(?:sampler_name|scheduler|guidance_scale|cfg_scale|steps|seed)"|"scheduler"\s*:\s*"(?:euler|dpm|ddim|k_[a-z_]+)"/i, strong: true },
  { label: 'Stable Diffusion / SDXL Checkpoint', regex: /\b(?:sd_xl|sdxl|stable[- ]diffusion|v1-5-pruned|sd15|dreamshaper|juggernaut|realisticvision|Fooocus|SD\.Next)\b/i, strong: true },
  { label: 'Midjourney', regex: /\bMidjourney\b|--v\s*[4567](\.\d)?\b|--ar\s+\d+:\d+/i, strong: true },
  { label: 'OpenAI / DALL-E / Sora', regex: /\b(DALL[-· ]?E|OpenAI|ChatGPT Image|Sora)\b/i, strong: true },
  { label: 'Microsoft Bing Image Creator / Designer', regex: /\b(Bing Image Creator|Microsoft Designer|DALL-E 3)\b/i, strong: true },
  { label: 'Google Imagen / SynthID Metadata', regex: /\b(Imagen|Google AI|Made with Google AI|SynthID|Gemini Image)\b/i, strong: true },
  { label: 'Adobe Firefly / Generative Fill', regex: /\b(Adobe Firefly|Firefly Image|Generative Fill)\b/i, strong: true },
  { label: 'Flux / Black Forest Labs', regex: /\b(FLUX\.1|Black Forest Labs)\b/i, strong: true },
  { label: 'Kling / Runway / Pika / Ideogram / Leonardo', regex: /\b(Kling AI|RunwayML|Pika Labs|Ideogram|Leonardo\.Ai|NovelAI|DreamStudio|Civitai|Recraft|Playground AI|Krea AI)\b/i, strong: true },
  { label: 'Qwen / Wan / Seedream / Hunyuan', regex: /\b(Qwen[- ]Image|Wan2\.\d|Seedream|HunyuanImage|Kolors)\b/i, strong: true },
  { label: 'Meta AI / Grok / xAI', regex: /\b(Meta AI|Imagine with Meta|Grok|xAI)\b/i, strong: true },
  { label: 'Generic AI Tag', regex: /\b(AI[- ]generated|Made with AI|Generative AI|Stable Diffusion)\b/i, strong: true },
]

const CAMERA_MAKER_RE = /\b(Canon|NIKON CORPORATION|SONY|FUJIFILM|OLYMPUS|Panasonic|LEICA|Apple|iPhone|Samsung|Google Pixel|Hasselblad)\b/i
const CAMERA_OPTICS_RE = /\b(ExposureTime|FNumber|ISOSpeedRatings|FocalLength|ShutterSpeedValue|ApertureValue)\b/i

const AI_NATIVE_DIMS = new Set([
  '512x512',
  '768x768',
  '1024x1024',
  '1024x1536',
  '1536x1024',
  '1024x1792',
  '1792x1024',
  '896x1152',
  '1152x896',
  '832x1216',
  '1216x832',
  '1344x768',
  '768x1344',
  '1408x768',
  '768x1408',
])

function extractPrintableAscii(bytes: Uint8Array, maxBytes = 131_072): string {
  const limit = Math.min(bytes.length, maxBytes)
  const chars: string[] = []
  for (let i = 0; i < limit; i++) {
    const b = bytes[i]!
    if ((b >= 32 && b <= 126) || b === 10 || b === 13 || b === 9) {
      chars.push(String.fromCharCode(b))
    } else if (chars.length > 0 && chars[chars.length - 1] !== ' ') {
      chars.push(' ')
    }
  }
  return chars.join('')
}

export function inspectImageBinaryMetadata(bytes: Uint8Array): MetadataInspection {
  // Inspect header + tail (JPEG/PNG/WebP XMP or C2PA JUMBF boxes can sit near start or end)
  const headText = extractPrintableAscii(bytes, 96_000)
  const tailStart = Math.max(0, bytes.length - 64_000)
  const tailText = tailStart > 0 ? extractPrintableAscii(bytes.subarray(tailStart), 64_000) : ''
  const combined = `${headText}\n${tailText}`

  const aiGeneratorHits: string[] = []
  const signals: string[] = []
  let c2paDetected = false

  // Keep the C2PA container signal distinct from an AI-provenance assertion.
  if (/c2pa|jumb|caBX/i.test(combined)) {
    if (!aiGeneratorHits.some((hit) => hit.includes('C2PA'))) {
      c2paDetected = true
      signals.push('C2PA Content Credentials container present (AI provenance not asserted)')
    }
  }

  for (const entry of AI_METADATA_PATTERNS) {
    if (entry.regex.test(combined)) {
      aiGeneratorHits.push(entry.label)
      signals.push(`Embedded metadata signature: ${entry.label}`)
    }
  }

  const cameraExifHits: string[] = []
  const makerMatch = combined.match(CAMERA_MAKER_RE)
  const opticsMatch = combined.match(CAMERA_OPTICS_RE)
  if (makerMatch && opticsMatch && aiGeneratorHits.length === 0) {
    cameraExifHits.push(`${makerMatch[1]} (${opticsMatch[1]})`)
    signals.push(`Authentic camera EXIF optics detected (${makerMatch[1]})`)
  } else if (aiGeneratorHits.length === 0 && !c2paDetected) {
    signals.push('No AI metadata signatures found (relying on pixel forensics)')
  }

  let scoreDelta = 0
  if (aiGeneratorHits.length > 0) scoreDelta += 58
  else if (c2paDetected) scoreDelta += 18
  if (cameraExifHits.length > 0) scoreDelta -= 28

  return {
    aiGeneratorHits,
    c2paDetected,
    cameraExifHits,
    scoreDelta,
    signals,
  }
}

function clamp100(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)))
}

/**
 * In-place radix-2 Cooley-Tukey FFT on real+imag arrays of power-of-2 length.
 */
function fft1d(re: Float64Array, im: Float64Array): void {
  const n = re.length
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1
    while (j & bit) {
      j ^= bit
      bit >>= 1
    }
    j ^= bit
    if (i < j) {
      ;[re[i], re[j]] = [re[j]!, re[i]!]
      ;[im[i], im[j]] = [im[j]!, im[i]!]
    }
  }

  for (let len = 2; len <= n; len <<= 1) {
    const ang = (-2 * Math.PI) / len
    const wlenRe = Math.cos(ang)
    const wlenIm = Math.sin(ang)
    for (let i = 0; i < n; i += len) {
      let wRe = 1
      let wIm = 0
      const half = len >> 1
      for (let j = 0; j < half; j++) {
        const uRe = re[i + j]!
        const uIm = im[i + j]!
        const vRe = re[i + j + half]! * wRe - im[i + j + half]! * wIm
        const vIm = re[i + j + half]! * wIm + im[i + j + half]! * wRe
        re[i + j] = uRe + vRe
        im[i + j] = uIm + vIm
        re[i + j + half] = uRe - vRe
        im[i + j + half] = uIm - vIm
        const nextWRe = wRe * wlenRe - wIm * wlenIm
        wIm = wRe * wlenIm + wIm * wlenRe
        wRe = nextWRe
      }
    }
  }
}

export function analyzeRgbaPixels(
  rgba: Uint8ClampedArray,
  width: number,
  height: number,
): { metrics: AiImageMetrics; signals: string[]; pixelAiScore: number } {
  if (width < 16 || height < 16 || rgba.length < width * height * 4) {
    return {
      metrics: { metadataScore: 50, spectrumScore: 50, noiseScore: 50, textureColorScore: 50 },
      signals: ['Image too small for high-confidence pixel forensics'],
      pixelAiScore: 50,
    }
  }

  const total = width * height
  const luma = new Float64Array(total)

  let highSatCount = 0
  for (let i = 0; i < total; i++) {
    const o = i * 4
    const r = rgba[o]!
    const g = rgba[o + 1]!
    const b = rgba[o + 2]!
    luma[i] = 0.299 * r + 0.587 * g + 0.114 * b

    const maxC = Math.max(r, g, b)
    const minC = Math.min(r, g, b)
    if (maxC > 40 && (maxC - minC) / maxC > 0.72) highSatCount++
  }

  // 1) Frequency Spectrum + Checkerboard / Upsampling Periodicity via 1D FFT across 32 sampled rows
  const fftSize = 1 << Math.min(8, Math.floor(Math.log2(Math.max(16, width))))
  const rowStep = Math.max(1, Math.floor(height / 32))
  const avgMag = new Float64Array(fftSize / 2)
  let rowSamples = 0
  const re = new Float64Array(fftSize)
  const im = new Float64Array(fftSize)

  for (let y = 0; y < height && rowSamples < 32; y += rowStep) {
    let mean = 0
    for (let x = 0; x < fftSize; x++) {
      const sx = Math.min(width - 1, Math.floor((x / fftSize) * width))
      const v = luma[y * width + sx]!
      re[x] = v
      im[x] = 0
      mean += v
    }
    mean /= fftSize
    for (let x = 0; x < fftSize; x++) re[x]! -= mean
    fft1d(re, im)
    for (let k = 1; k < fftSize / 2; k++) {
      avgMag[k]! += Math.hypot(re[k]!, im[k]!)
    }
    rowSamples++
  }

  let lowE = 0
  let highE = 0
  const quarterIdx = Math.max(2, Math.floor(fftSize / 4))
  const halfNyqIdx = Math.max(3, Math.floor(fftSize / 2) - 1)
  for (let k = 1; k < fftSize / 2; k++) {
    const val = avgMag[k]! / Math.max(1, rowSamples)
    if (k < fftSize / 6) lowE += val
    else if (k >= fftSize / 3) highE += val
  }

  const highRatio = highE / Math.max(1e-6, lowE + highE)
  const qSpike =
    avgMag[quarterIdx]! /
    Math.max(1e-6, 0.5 * ((avgMag[quarterIdx - 1] ?? 1) + (avgMag[quarterIdx + 1] ?? 1)))
  const nyqSpike =
    avgMag[halfNyqIdx]! / Math.max(1e-6, avgMag[halfNyqIdx - 1] ?? 1)

  let spectrumScore = 50
  if (highRatio < 0.085) spectrumScore += 14
  else if (highRatio < 0.14) spectrumScore += 8
  else if (highRatio > 0.32) spectrumScore -= 10
  if (qSpike > 1.38 || nyqSpike > 1.45) spectrumScore += 25
  spectrumScore = clamp100(spectrumScore)

  // 2) Spatial Noise Residual & Shot-Noise Consistency across 12x12 patches
  const block = 12
  const blockVars: number[] = []
  const blockMeans: number[] = []
  for (let by = 1; by + block < height - 1; by += block) {
    for (let bx = 1; bx + block < width - 1; bx += block) {
      let sum = 0
      let sumSq = 0
      let lSum = 0
      let count = 0
      for (let y = by; y < by + block; y++) {
        for (let x = bx; x < bx + block; x++) {
          const idx = y * width + x
          const lap =
            4 * luma[idx]! -
            luma[idx - 1]! -
            luma[idx + 1]! -
            luma[idx - width]! -
            luma[idx + width]!
          sum += lap
          sumSq += lap * lap
          lSum += luma[idx]!
          count++
        }
      }
      const meanLap = sum / count
      const variance = Math.max(0, sumSq / count - meanLap * meanLap)
      blockVars.push(variance)
      blockMeans.push(lSum / count)
    }
  }

  const sortedVars = [...blockVars].sort((a, b) => a - b)
  const quantile = (p: number): number => sortedVars[Math.floor(sortedVars.length * p)] ?? 0
  const lowNoiseFloor = quantile(0.15)
  const medianNoise = quantile(0.5)
  const highNoise = quantile(0.85)

  // Full-resolution neighbour luma difference: separates crisp high-detail
  // synthetic renders from photos that still contain smooth/flat regions.
  let microDiffSum = 0
  let microDiffCount = 0
  for (let y = 0; y < height; y++) {
    const row = y * width
    for (let x = 0; x < width; x++) {
      const idx = row + x
      if (x + 1 < width) {
        microDiffSum += Math.abs(luma[idx + 1]! - luma[idx]!)
        microDiffCount++
      }
      if (y + 1 < height) {
        microDiffSum += Math.abs(luma[idx + width]! - luma[idx]!)
        microDiffCount++
      }
    }
  }
  const avgMicroDiff = microDiffSum / Math.max(1, microDiffCount)

  // Shot-noise correlation: real cameras show slight positive correlation between brightness and micro-noise in smooth patches
  let darkSum = 0
  let darkN = 0
  let brightSum = 0
  let brightN = 0
  for (let i = 0; i < blockVars.length; i++) {
    if (blockMeans[i]! < 95) {
      darkSum += blockVars[i]!
      darkN++
    } else if (blockMeans[i]! > 150) {
      brightSum += blockVars[i]!
      brightN++
    }
  }
  const darkAvg = darkN ? darkSum / darkN : 0
  const brightAvg = brightN ? brightSum / brightN : 0

  // Calibrated on real camera photos vs diffusion outputs: AI/diffusion images
  // often have uniform micro-texture across almost every patch (high q15/q50
  // floor and high median/q85 ratio), while compressed camera photos still
  // contain flat, low-noise regions. Extremely clean low-detail surfaces point
  // to vector/rendered/synthetic gradients; very strong grain points to a
  // sensor-captured photo.
  const lowNoiseRatio = lowNoiseFloor / Math.max(1, medianNoise)
  const medianToHighRatio = medianNoise / Math.max(1, highNoise)
  let noiseScore = 50
  if (medianToHighRatio > 0.3) noiseScore += 18
  else if (medianToHighRatio > 0.18) noiseScore += 14
  else if (medianToHighRatio > 0.1) noiseScore += 8
  else if (medianToHighRatio < 0.06) noiseScore -= 12

  if (lowNoiseRatio > 0.15) noiseScore += 12
  else if (lowNoiseRatio < 0.015) noiseScore -= 8

  if (darkN >= 3 && brightN >= 3 && darkAvg > brightAvg * 1.18) {
    noiseScore += 8
  }
  if (medianNoise < 3 && avgMicroDiff < 2.5 && lowNoiseFloor < 1) {
    // Perfectly smooth surface with no sensor grain at all (synthetic render).
    noiseScore = Math.max(noiseScore, 80)
  }
  if (medianNoise > 1500) noiseScore -= 28
  noiseScore = clamp100(noiseScore)

  // 3) Fine-detail energy + saturation profile
  let lumaGrad = 0
  let sampleCount = 0
  for (let y = 1; y < height - 1; y += 2) {
    for (let x = 1; x < width - 1; x += 2) {
      const idx = y * width + x
      lumaGrad += Math.abs(luma[idx + 1]! - luma[idx]!) + Math.abs(luma[idx + width]! - luma[idx]!)
      sampleCount++
    }
  }

  const avgLumaGrad = lumaGrad / Math.max(1, sampleCount)
  const highSatRatio = highSatCount / total

  let textureColorScore = 50
  if (avgMicroDiff >= 8) textureColorScore += 14
  else if (avgMicroDiff >= 6.5) textureColorScore += 10
  else if (avgMicroDiff >= 5) textureColorScore += 4
  else if (avgMicroDiff <= 3) textureColorScore -= 10
  else if (avgMicroDiff <= 4) textureColorScore -= 5

  if (avgLumaGrad >= 16) textureColorScore += 8
  else if (avgLumaGrad >= 13) textureColorScore += 4
  else if (avgLumaGrad < 7) textureColorScore -= 6

  if (highSatRatio > 0.25) textureColorScore += 5
  else if (highSatRatio > 0.14) textureColorScore += 2

  if (medianNoise > 1500) textureColorScore -= 18
  textureColorScore = clamp100(textureColorScore)

  const signals: string[] = []
  if (qSpike > 1.38 || nyqSpike > 1.45) {
    signals.push('Periodic neural-decoder / upsampling spikes in frequency spectrum')
  } else if (highRatio < 0.085) {
    signals.push('Lower high-frequency detail density in the frequency spectrum')
  }

  if (medianNoise < 3 && avgMicroDiff < 2.5 && lowNoiseFloor < 1) {
    signals.push('Perfectly smooth micro-texture with almost no sensor grain (rendered or heavily denoised)')
  } else if (noiseScore >= 64) {
    signals.push('Uniform fine-scale micro-texture across patches with few flat noise-free areas')
  } else if (noiseScore <= 38) {
    signals.push('Flat-patch distribution or strong grain consistent with camera capture')
  }

  if (textureColorScore >= 64) {
    signals.push('High uniform detail energy and/or saturated palette')
  } else if (textureColorScore <= 38) {
    signals.push('Lower micro-detail with smooth/reduced-texture areas')
  }

  const clampedSpectrum = clamp100(spectrumScore)
  const pixelAiScore = clamp100(
    50 +
      (noiseScore - 50) * 0.42 +
      (textureColorScore - 50) * 0.38 +
      (clampedSpectrum - 50) * 0.2,
  )
  return {
    metrics: {
      metadataScore: 50,
      spectrumScore: clampedSpectrum,
      noiseScore,
      textureColorScore,
    },
    signals,
    pixelAiScore,
  }
}

function aiImageSummary(
  classification: AiImageReport['classification'],
  combinedAiProb: number,
  sourceType: AiImageReport['sourceType'],
  detectedGenerator?: string,
  modelName?: string,
): string {
  if (detectedGenerator) {
    return `Detected ${detectedGenerator} provenance signature with ${combinedAiProb}% AI likelihood.`
  }
  if (modelName) {
    return `${modelName} scored this ${sourceType.replace('-', ' ')} at ${combinedAiProb}% AI likelihood.`
  }
  if (classification === 'ai') {
    return `Pixel spectrum & noise forensics indicate AI synthesis (${combinedAiProb}% AI likelihood).`
  }
  if (classification === 'uncertain') {
    return `Image shows mixed compression/synthetic characteristics (${combinedAiProb}% AI score).`
  }
  return `Spectrum and sensor noise patterns align with real camera/human imagery (${100 - combinedAiProb}% real confidence).`
}

export function buildAiImageScanReport(params: {
  sourceType: AiImageReport['sourceType']
  previewUrl?: string
  width: number
  height: number
  pixelWidth?: number
  pixelHeight?: number
  bytes?: Uint8Array
  rgba: Uint8ClampedArray
  neuralResult?: { artificialScore: number; humanScore: number; modelName: string }
  neuralError?: string
}): ScanReport {
  const meta = params.bytes ? inspectImageBinaryMetadata(params.bytes) : null
  const pixel = analyzeRgbaPixels(
    params.rgba,
    params.pixelWidth ?? params.width,
    params.pixelHeight ?? params.height,
  )

  const dimKey = `${params.width}x${params.height}`
  const isAiNativeDim = AI_NATIVE_DIMS.has(dimKey)

  let metadataScore = 50
  if (meta) {
    metadataScore = clamp100(50 + meta.scoreDelta + (isAiNativeDim ? 8 : 0))
  } else if (isAiNativeDim) {
    metadataScore = 62
  }

  const neuralScore = params.neuralResult ? clamp100(params.neuralResult.artificialScore * 100) : undefined

  let combinedAiProb: number
  if (meta && meta.aiGeneratorHits.length > 0) {
    combinedAiProb = Math.max(94, neuralScore ?? 94)
  } else if (typeof neuralScore === 'number') {
    // A confident on-device neural verdict dominates; pixel heuristics are
    // supporting evidence only. When the neural score sits near 50/50, blend
    // more pixel evidence so the final result falls into "uncertain" naturally.
    const certainty = Math.min(1, Math.abs(neuralScore - 50) / 50)
    const neuralWeight = 0.72 + 0.22 * certainty
    const cameraAdjustment = meta && meta.cameraExifHits.length > 0 && neuralScore < 78 ? -10 : 0
    combinedAiProb = clamp100(neuralScore * neuralWeight + pixel.pixelAiScore * (1 - neuralWeight) + cameraAdjustment)
  } else {
    combinedAiProb = pixel.pixelAiScore
    if (meta && meta.cameraExifHits.length > 0) {
      combinedAiProb = clamp100(pixel.pixelAiScore * 0.55 + 10)
    } else if (isAiNativeDim) {
      combinedAiProb = clamp100(pixel.pixelAiScore + 6)
    }
  }

  const classification: AiImageReport['classification'] =
    combinedAiProb >= 78 ? 'ai' : combinedAiProb < 40 ? 'real' : 'uncertain'

  const label =
    classification === 'ai'
      ? `Possible AI-Generated (${combinedAiProb}% AI score)`
      : classification === 'uncertain'
        ? `Uncertain / Mixed Signals (${combinedAiProb}% AI score)`
        : `Likely Real / Human-Made (${100 - combinedAiProb}% confidence)`

  const severity: Severity =
    classification === 'ai' ? 'suspicious' : classification === 'uncertain' ? 'unknown' : 'safe'

  const neuralSignals = params.neuralResult
    ? [
        `${params.neuralResult.modelName}: ${neuralScore}% artificial / ${clamp100(params.neuralResult.humanScore * 100)}% real`,
      ]
    : []
  const neuralWarning = params.neuralError?.trim()
    ? `Neural AI model unavailable: ${params.neuralError.trim().slice(0, 200)}. Pixel and metadata analysis used instead.`
    : undefined

  const allSignals = [
    ...neuralSignals,
    ...(neuralWarning ? [neuralWarning] : []),
    ...(meta?.signals ?? []),
    ...pixel.signals,
    ...(isAiNativeDim ? [`Dimensions (${dimKey}) match common diffusion output grid`] : []),
  ]

  const detectedGenerator = meta?.aiGeneratorHits[0]
  const findings: ScanReport['findings'] = []
  if (detectedGenerator) {
    findings.push({
      title: `Embedded AI provenance signature: ${detectedGenerator}`,
      explanation: `The file metadata contains a generator/provenance signature (${detectedGenerator}). Embedded metadata can be stripped or edited.`,
      severity: 'suspicious',
    })
  }
  if (meta?.c2paDetected) {
    findings.push({
      title: 'C2PA Content Credentials container found',
      explanation: 'A Content Credentials container is present without a clear AI-provenance assertion.',
      severity: 'unknown',
    })
  }
  if (meta && meta.cameraExifHits.length > 0 && !detectedGenerator) {
    findings.push({
      title: `Camera EXIF optics detected (${meta.cameraExifHits[0]})`,
      explanation: 'Maker and exposure fields match a camera capture, though EXIF can be copied.',
      severity: 'safe',
    })
  }
  if (params.neuralResult && typeof neuralScore === 'number') {
    findings.push({
      title: `${params.neuralResult.modelName}: ${neuralScore}% artificial / ${clamp100(params.neuralResult.humanScore * 100)}% real`,
      explanation: 'On-device neural image forensics score.',
      severity: neuralScore >= 78 ? 'suspicious' : neuralScore < 40 ? 'safe' : 'unknown',
    })
  } else if (neuralWarning) {
    findings.push({
      title: `Neural AI model unavailable: ${params.neuralError!.trim().slice(0, 160)}`,
      explanation: `${neuralWarning}`,
      severity: 'unknown',
    })
  }
  if (!params.neuralResult && detectedGenerator) {
    findings.push({
      title: `AI likelihood ${combinedAiProb}%`,
      explanation: aiImageSummary(classification, combinedAiProb, params.sourceType, detectedGenerator),
      severity,
    })
  }
  if (!params.neuralResult && !detectedGenerator) {
    findings.push({
      title: `Local forensics: ${combinedAiProb}% AI likelihood`,
      explanation: aiImageSummary(classification, combinedAiProb, params.sourceType, detectedGenerator),
      severity,
    })
  }
  for (const signal of pixel.signals.slice(0, 3)) {
    findings.push({
      title: `Pixel forensics: ${signal}`,
      explanation: `Image pixel statistics: ${signal}.`,
      severity: 'unknown',
    })
  }
  const aiImage: AiImageReport = {
    aiProbability: combinedAiProb,
    classification,
    label,
    ...(detectedGenerator ? { detectedGenerator } : {}),
    sourceType: params.sourceType,
    ...(params.previewUrl ? { previewUrl: params.previewUrl } : {}),
    dimensions: dimKey,
    summary: aiImageSummary(classification, combinedAiProb, params.sourceType, detectedGenerator, params.neuralResult?.modelName),
    signals: allSignals,
    metrics: {
      ...(typeof neuralScore === 'number' ? { neuralScore } : {}),
      ...pixel.metrics,
      metadataScore,
    },
  }

  return {
    severity,
    verdict: label,
    summary: aiImage.summary,
    findings,
    riskScore: combinedAiProb,
    source: 'image',
    ...(params.previewUrl ? { target: params.previewUrl } : {}),
    engine: 'local',
    timestamp: new Date().toISOString(),
    aiImage,
  }
}
