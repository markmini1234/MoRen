// @ts-nocheck -- @types/node is not installed; this file only runs in Node via Vite.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev mode: index.html is served by Vite, so inject the backend API token on proxied calls.
const tokenFile = resolve(__dirname, "../data/.api_token");
const apiProxy = {
  target: "http://127.0.0.1:8000",
  configure: (proxy: { on: (event: string, cb: (req: { setHeader: (k: string, v: string) => void }) => void) => void }) => {
    proxy.on("proxyReq", (req) => {
      try {
        req.setHeader("X-AIPentest-Token", readFileSync(tokenFile, "utf8").trim());
      } catch {
        // backend has not created the token yet
      }
    });
  },
};

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": apiProxy,
      "/lab": "http://127.0.0.1:8000",
    },
  },
});
