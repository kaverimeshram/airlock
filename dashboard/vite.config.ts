import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

function normalizeBase(raw: string | undefined): string {
  if (!raw) return "/";
  let base = raw.trim();
  if (!base) return "/";
  if (!base.startsWith("/")) base = `/${base}`;
  if (!base.endsWith("/")) base = `${base}/`;
  return base;
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const base = normalizeBase(process.env.VITE_BASE ?? env.VITE_BASE);
  return {
    base,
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
  };
});
