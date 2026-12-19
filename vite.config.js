import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In development (`npm run dev`), requests to /api are forwarded to the engine.
// Point VITE_API_PROXY at the engine; default assumes an SSH tunnel on port 8000.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: process.env.VITE_API_PROXY || 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
})
