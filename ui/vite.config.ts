import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { brotliCompressSync, constants, gzipSync } from 'node:zlib'
import tailwind from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import type { Plugin } from 'vite'
import { defineConfig } from 'vitest/config'

// The program serves the .br or .gz file beside each one, so nothing is compressed while a page waits.
const compress = (): Plugin => ({
  name: 'compress',
  apply: 'build',
  closeBundle() {
    const out = path.resolve('dist')
    for (const f of readdirSync(out, { recursive: true }).map(String)) {
      if (!/\.(js|css|html|svg|json|woff2?)$/.test(f) || /\.woff2$/.test(f)) continue
      const data = readFileSync(path.join(out, f))
      writeFileSync(path.join(out, f + '.br'), brotliCompressSync(data, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }))
      writeFileSync(path.join(out, f + '.gz'), gzipSync(data, { level: 9 }))
    }
  },
})

export default defineConfig({
  plugins: [react(), tailwind(), compress()],
  // See src/tv.ts.
  resolve: { alias: [{ find: '@', replacement: new URL('./src', import.meta.url).pathname }, { find: /^tailwind-variants$/, replacement: new URL('./src/tv.ts', import.meta.url).pathname }] },
  build: { assetsDir: 'assets', sourcemap: false },
  server: { proxy: { '/api': 'http://localhost:8080' } },
  test: { environment: 'jsdom', globals: true, include: ['src/**/*.test.{ts,tsx}'], setupFiles: ['src/test/setup.ts'] },
})
