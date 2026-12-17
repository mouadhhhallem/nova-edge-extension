import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { compileCommunityRules } from '../src/shared/community-rules.ts'

const root = new URL('../public/', import.meta.url)
const readJson = async (url) => {
  const response = await fetch(url)
  if (!response.ok) throw new Error(`Filter download failed: HTTP ${response.status}`)
  return response.json()
}
const readText = async (url) => {
  const response = await fetch(url)
  if (!response.ok) throw new Error(`Filter download failed: HTTP ${response.status}`)
  return response.text()
}
let source, license, revision
if (process.argv.includes('--offline')) {
  source = await readFile(new URL('rules/source/hagezi-light.txt', root), 'utf8')
  license = await readFile(new URL('licenses/hagezi-GPL-3.0.txt', root), 'utf8')
  revision = JSON.parse(await readFile(new URL('rules/community-source.json', root), 'utf8')).revision
} else {
  revision = (await readJson('https://api.github.com/repos/hagezi/dns-blocklists/commits/main')).sha
  if (!/^[a-f0-9]{40}$/.test(revision)) throw new Error('Invalid filter source revision')
  ;[source, license] = await Promise.all([
    readText(`https://raw.githubusercontent.com/hagezi/dns-blocklists/${revision}/adblock/light.txt`),
    readText(`https://raw.githubusercontent.com/hagezi/dns-blocklists/${revision}/LICENSE`),
  ])
}
const rules = compileCommunityRules(source)
const domains = rules.reduce((count, rule) => count + rule.condition.requestDomains.length, 0)
if (domains < 10_000 || domains > 250_000) throw new Error('Unexpected filter size; review the source')
await mkdir(new URL('rules/source/', root), { recursive: true })
await mkdir(new URL('licenses/', root), { recursive: true })
await writeFile(new URL('rules/community-ads.json', root), JSON.stringify(rules) + '\n')
await writeFile(new URL('rules/source/hagezi-light.txt', root), source)
await writeFile(new URL('licenses/hagezi-GPL-3.0.txt', root), license)
const metadata = {
  name: 'HaGeZi Multi LIGHT', revision, license: 'GPL-3.0',
  source: `https://github.com/hagezi/dns-blocklists/blob/${revision}/adblock/light.txt`,
  sha256: createHash('sha256').update(source).digest('hex'),
  modifiedBy: 'NOVA: grouped domains into third-party subresource DNR rules; excluded playback and consent hosts.',
  domains, rules: rules.length,
}
await writeFile(new URL('rules/community-source.json', root), JSON.stringify(metadata, null, 2) + '\n')
console.log(`Bundled ${domains} community domains in ${rules.length} native rules: ${fileURLToPath(root)}`)
