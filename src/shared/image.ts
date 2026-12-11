import type { ImageScanResult, ImageVerdict } from './types.ts'

export const MAX_IMAGE_BYTES = 10 * 1024 * 1024
export const MAX_IMAGE_DATA_URL_LENGTH = Math.ceil(MAX_IMAGE_BYTES / 3) * 4 + 128
export const AI_IMAGE_MODEL = 'onnx-community/ai-image-detection-ONNX'
export const AI_IMAGE_MODEL_REVISION = 'e3cfe99f2841930a040a6281682c10c989965603'
export const AI_IMAGE_MODEL_Q4_BYTES = 56_757_898
export const ALLOWED_IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp'])
const LIKELY_AI_THRESHOLD = 0.9
const LIKELY_REAL_THRESHOLD = 0.1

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
  if (aiScore >= LIKELY_AI_THRESHOLD) verdict = 'likely-ai'
  else if (aiScore <= LIKELY_REAL_THRESHOLD) verdict = 'likely-real'
  else verdict = 'inconclusive'

  return { verdict, aiScore }
}
