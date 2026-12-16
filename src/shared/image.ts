import type { ImageScanResult, ImageVerdict } from './types.ts'

export const MAX_IMAGE_BYTES = 10 * 1024 * 1024
export const MAX_IMAGE_DATA_URL_LENGTH = Math.ceil(MAX_IMAGE_BYTES / 3) * 4 + 128
export const AI_IMAGE_MODEL_LABEL = 'Tamarillo AI Image Forensics Guard Tiny'
export const AI_IMAGE_MODEL = 'Tamarillo/ai-image-forensics-guard-tiny'
export const AI_IMAGE_MODEL_REVISION = 'a1e04a2cf66fbd7f91ffc5e0d5e93d4a5032e124'
export const ALLOWED_IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp'])

export function validateImageFile(file: { type: string; size: number }): void {
  if (!ALLOWED_IMAGE_TYPES.has(file.type)) {
    throw new Error('Choose a PNG, JPEG, or WebP image. Video files are not supported.')
  }
  if (file.size === 0) throw new Error('The selected image is empty.')
  if (file.size > MAX_IMAGE_BYTES) {
    throw new Error('The image is too large. Maximum size is 10 MB.')
  }
}

export function classifyAiScore(aiScore: number): ImageScanResult {
  if (!Number.isFinite(aiScore) || aiScore < 0 || aiScore > 1) {
    throw new Error('The image detector returned an invalid score.')
  }

  let verdict: ImageVerdict
  if (aiScore >= 0.8) verdict = 'likely-ai'
  else if (aiScore <= 0.2) verdict = 'likely-real'
  else verdict = 'inconclusive'

  return { verdict, aiScore }
}
