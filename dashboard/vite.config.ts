import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  css: { postcss: { plugins: [] } },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: process.env.AIRLOCK_GATEWAY ?? "http://localhost:8787",
        changeOrigin: true,
      },
    },
  },
});
