import { fileURLToPath } from 'node:url'
import { build } from 'vite'

const entries = [
  { name: 'content', file: './src/content.ts', globalName: 'NovaContent' },
  { name: 'webmail', file: './src/webmail.ts', globalName: 'NovaWebmail' },
]

for (const entry of entries) {
  await build({
    configFile: false,
    publicDir: false,
    build: {
      outDir: 'dist',
      emptyOutDir: false,
      lib: {
        entry: fileURLToPath(new URL(`../${entry.file}`, import.meta.url)),
        name: entry.globalName,
        formats: ['iife'],
        fileName: () => `${entry.name}.js`,
      },
    },
  })
}
