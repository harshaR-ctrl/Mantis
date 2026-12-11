import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Dev: the dashboard calls /api/*, proxied to the FastAPI gateway. Build: served by FastAPI itself.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { '/api': { target: 'http://127.0.0.1:8000', rewrite: (p) => p.replace(/^\/api/, '') } },
  },
})
