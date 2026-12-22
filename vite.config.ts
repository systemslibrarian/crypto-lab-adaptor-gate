import { defineConfig } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide'
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit'

export default defineConfig({
  worker: { format: 'es' as const },
  build: { target: 'es2022' },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'adaptor-gate-python-kit.zip', prefix: 'adaptor-gate-python-kit' }),
  ],
  // Read the real repo name; Pages serves the lab under this subpath.
  base: '/crypto-lab-adaptor-gate/',
  test: {
    // e2e/ holds Playwright specs. Collecting them as unit tests makes Vitest
    // import @playwright/test and fail, so scope the run to src.
    include: ['src/**/*.test.ts'],
  },
})
