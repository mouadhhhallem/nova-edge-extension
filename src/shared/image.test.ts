import assert from 'node:assert/strict'
import test from 'node:test'
import { classifyAiScore, validateImageFile } from './image.ts'

test('image selection accepts bounded still-image formats, not video', () => {
  assert.doesNotThrow(() => validateImageFile({ type: 'image/png', size: 1024 }))
  assert.throws(() => validateImageFile({ type: 'video/mp4', size: 1024 }), /video files are not supported/i)
  assert.throws(() => validateImageFile({ type: 'image/png', size: 10 * 1024 * 1024 + 1 }), /too large/i)
})

test('image score distinguishes strong results from an uncertain middle band', () => {
  assert.deepEqual(classifyAiScore(0.9), { verdict: 'likely-ai', aiScore: 0.9 })
  assert.deepEqual(classifyAiScore(0.1), { verdict: 'likely-real', aiScore: 0.1 })
  assert.deepEqual(classifyAiScore(0.5), { verdict: 'inconclusive', aiScore: 0.5 })
  assert.throws(() => classifyAiScore(Number.NaN), /invalid score/i)
})

test('Sightengine benchmark outputs that misclassify its real example stay inconclusive', () => {
  assert.equal(classifyAiScore(0.7563).verdict, 'inconclusive')
  assert.equal(classifyAiScore(0.8721).verdict, 'inconclusive')
})
