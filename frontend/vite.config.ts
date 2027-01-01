import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

// `npm run dev` serves the dashboard on port 5173 and passes API calls on to
// `python app.py`, so you can change the interface without rebuilding it.
export default defineConfig(({ mode }) => ({
  plugins: [react()],
  base: './',
  build: {
    outDir: mode === 'demo' ? 'build-demo' : 'build',
    // Trident's Content-Security-Policy doesn't allow fonts inside the CSS.
    assetsInlineLimit: 0,
  },
  server: {
    proxy: { '/api': 'http://127.0.0.1:5000' },
  },
  test: {
    environment: 'jsdom',
  },
}));
