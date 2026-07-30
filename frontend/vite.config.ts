import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

function createSecurityHeaders(isDevelopmentServer: boolean) {
  const developmentInlineSource = isDevelopmentServer ? " 'unsafe-inline'" : ''

  return {
    'Cache-Control': 'no-store, no-cache, must-revalidate, private',
    'Content-Security-Policy':
      `default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; img-src 'self' data:; script-src 'self'${developmentInlineSource}; style-src 'self'${developmentInlineSource}; connect-src 'self' https://localhost:3000 https://127.0.0.1:3000 wss://localhost:5173`,
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Referrer-Policy': 'no-referrer',
    'Strict-Transport-Security': 'max-age=31536000',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  }
}

// https://vite.dev/config/
export default defineConfig(({ command, isPreview }) => {
  const securityHeaders = createSecurityHeaders(
    command === 'serve' && !isPreview,
  )
  const https =
    command === 'serve'
      ? {
          key: readFileSync(
            fileURLToPath(
              new URL('../backend/certs/server-key.pem', import.meta.url),
            ),
          ),
          cert: readFileSync(
            fileURLToPath(
              new URL('../backend/certs/server-cert.pem', import.meta.url),
            ),
          ),
        }
      : undefined

  return {
    plugins: [react()],
    server: {
      host: 'localhost',
      port: 5173,
      strictPort: true,
      https,
      headers: securityHeaders,
    },
    preview: {
      host: 'localhost',
      port: 5173,
      strictPort: true,
      https,
      headers: securityHeaders,
    },
  }
})
