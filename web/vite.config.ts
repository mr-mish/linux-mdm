import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// `npm run dev` proxies the API to a local mdm-server (MDM_SERVER, default
// https://localhost:8443). The production build is embedded in mdm-server.
export default defineConfig({
  plugins: [vue()],
  base: './',
  build: { outDir: 'dist', emptyOutDir: true, assetsDir: 'assets' },
  server: {
    proxy: { '/v1': { target: process.env.MDM_SERVER ?? 'https://localhost:8443', secure: false } },
  },
})
