import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The dashboard is served by Nginx from the same origin as the API
// (https://localhost:8443), so no dev proxy or CORS setup is needed.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    sourcemap: false,
    // Keep everything in external files: the CSP forbids inline scripts.
    assetsInlineLimit: 0,
    // One admin page served from localhost; most of the bundle is Recharts.
    chunkSizeWarningLimit: 800,
  },
});
