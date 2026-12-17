import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The dev server forwards /api/* to the FastAPI backend, so the browser
// never makes a cross-origin request.  Start the backend on port 8000.
const backend = "http://127.0.0.1:8000";
const forward = {
  "/api": {
    target: backend,
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api/, ""),
  },
};

export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: forward },
  preview: { port: 4173, proxy: forward }, // `npm run preview` works the same way
  test: { environment: "node", include: ["src/**/*.test.ts"] },
});
