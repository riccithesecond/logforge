import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The Go server is the only backend. In dev, Vite proxies /api to it; the
// browser's Origin (http://localhost:5173) must be listed in
// LOGFORGE_ALLOWED_ORIGINS, which scripts/dev.ps1 sets.
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target: "http://127.0.0.1:8787", changeOrigin: true },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    // Keep fonts as files: CSP font-src 'self' and offline use.
    assetsInlineLimit: 0,
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test-setup.ts"],
    css: false,
  },
});
