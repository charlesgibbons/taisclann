import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In development the Vite server proxies /api to the Go backend. The Origin
// header is rewritten so the backend's cross-origin check sees its own origin.
const backend = process.env.TAISCLANN_BACKEND ?? 'https://localhost:8443'

export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', sourcemap: false, chunkSizeWarningLimit: 1200 },
  server: {
    host: true,
    port: 5173,
    proxy: {
      '/api': {
        target: backend,
        changeOrigin: true,
        secure: false, // the development backend uses a self-signed certificate
        configure: (proxy) => {
          proxy.on('proxyReq', (req) => req.setHeader('origin', backend))
        },
      },
    },
  },
})
