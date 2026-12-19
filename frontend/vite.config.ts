import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the frontend talks to `wgclient --dev-ui` (default
// 127.0.0.1:34115), which forwards calls to the development service.
const devUI = process.env.WGC_DEV_UI ?? "http://127.0.0.1:34115";

export default defineConfig({
  plugins: [react()],
  base: "./",
  build: { outDir: "dist", emptyOutDir: true, assetsInlineLimit: 0, chunkSizeWarningLimit: 1500 },
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/rpc": devUI, "/events": devUI },
  },
});
