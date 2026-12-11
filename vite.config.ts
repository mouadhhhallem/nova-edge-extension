import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'

export default defineConfig({
  base: './',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      input: {
        background: fileURLToPath(new URL('./src/background.ts', import.meta.url)),
        content: fileURLToPath(new URL('./src/content.ts', import.meta.url)),
        offscreen: fileURLToPath(new URL('./src/offscreen.ts', import.meta.url)),
        popup: fileURLToPath(new URL('./popup.html', import.meta.url)),
        offscreenPage: fileURLToPath(new URL('./offscreen.html', import.meta.url)),
      },
      output: {
        entryFileNames: '[name].js',
        chunkFileNames: 'chunks/[name].js',
        assetFileNames: 'assets/[name][extname]',
      },
    },
  },
})
