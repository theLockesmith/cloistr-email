/// <reference types="vitest" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { buildVersionPlugin } from '@cloistr/vite-config'

// https://vitejs.dev/config/
export default defineConfig({
  // buildVersionPlugin writes dist/version.json (commit, ref, pipeline,
  // builtAt) so a deploy can be proven by the commit it serves.
  plugins: [react(), buildVersionPlugin()],
  server: {
    port: 3000,
    strictPort: false,
    proxy: {
      '/api': {
        target: process.env.VITE_API_URL || 'http://localhost:8080',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, '/api')
      }
    }
  },
  test: {
    setupFiles: ['./src/test-config.ts'],
    testTimeout: 20_000 // whole pages are drawn, on machines that are busy
  },
  build: {
    outDir: 'dist',
    sourcemap: false
  }
})
