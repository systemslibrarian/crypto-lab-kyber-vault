import { defineConfig } from 'vite';
import { lockedImplementation } from './locked-implementation.ts';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

function normalizeBasePath(basePath: string): string {
  const trimmed = basePath.trim();
  if (trimmed === '' || trimmed === '/') {
    return '/';
  }
  return `/${trimmed.replace(/^\/+|\/+$/g, '')}/`;
}

export default defineConfig(({ mode }) => {
  const configuredBase = process.env.VITE_BASE_PATH;
  const fallbackBase = mode === 'production' ? '/crypto-lab-kyber-vault/' : '/';

  return {
    base: normalizeBasePath(configuredBase ?? fallbackBase),
    // The Challenge runs student Python in the page. Both files it needs are served
    // from this site: the Python runtime and the take-home kit built from python/.
    plugins: [
      pyodideAssets(),
      pythonKit({ directory: 'python', fileName: 'kyber-vault-python-kit.zip', prefix: 'kyber-vault-python-kit' }),
    ],
    worker: { format: 'es' as const },
    build: { target: 'es2022' },
    define: {
      __NOBLE_POST_QUANTUM_VERSION__: JSON.stringify(lockedImplementation.version),
      __NOBLE_POST_QUANTUM_INTEGRITY__: JSON.stringify(lockedImplementation.integrity),
    },
  };
});
