import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

const tls12AeadCiphers = [
  "ECDHE-RSA-AES256-GCM-SHA384",
  "ECDHE-RSA-AES128-GCM-SHA256",
  "ECDHE-RSA-CHACHA20-POLY1305",
].join(":");

function httpsOrigin(value: string | undefined): string | undefined {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url.origin : undefined;
  } catch {
    return undefined;
  }
}

function createSecurityHeaders(
  isDevelopmentServer: boolean,
  configuredApiUrl?: string,
  configuredFrontendUrl?: string,
) {
  const developmentInlineSource = isDevelopmentServer ? " 'unsafe-inline'" : "";
  const connectSources = new Set([
    "'self'",
    "https://localhost:3000",
    "https://127.0.0.1:3000",
    "wss://localhost:5173",
  ]);
  const apiOrigin = httpsOrigin(configuredApiUrl);
  const frontendOrigin = httpsOrigin(configuredFrontendUrl);
  if (apiOrigin) connectSources.add(apiOrigin);
  if (frontendOrigin) {
    connectSources.add(frontendOrigin);
    const frontendWebSocketUrl = new URL(frontendOrigin);
    frontendWebSocketUrl.protocol = "wss:";
    connectSources.add(frontendWebSocketUrl.origin);
  }

  return {
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Content-Security-Policy": `default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; img-src 'self' data:; script-src 'self'${developmentInlineSource}; style-src 'self'${developmentInlineSource}; connect-src ${[...connectSources].join(" ")}`,
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  };
}

// https://vite.dev/config/
export default defineConfig(({ command, isPreview, mode }) => {
  const environment = loadEnv(mode, process.cwd(), "");
  const securityHeaders = createSecurityHeaders(
    command === "serve" && !isPreview,
    environment.VITE_API_URL,
    environment.VITE_FRONTEND_URL,
  );
  const https =
    command === "serve"
      ? {
          key: readFileSync(
            fileURLToPath(
              new URL("../backend/certs/server-key.pem", import.meta.url),
            ),
          ),
          cert: readFileSync(
            fileURLToPath(
              new URL("../backend/certs/server-cert.pem", import.meta.url),
            ),
          ),
          minVersion: "TLSv1.2" as const,
          ciphers: tls12AeadCiphers,
          honorCipherOrder: true,
        }
      : undefined;

  return {
    plugins: [react()],
    server: {
      // Listen on IPv6 with dual-stack enabled so localhost (::1 first on
      // Windows) does not wait before falling back to 127.0.0.1.
      host: "::",
      port: 5173,
      strictPort: true,
      https,
      headers: securityHeaders,
    },
    preview: {
      host: "::",
      port: 5173,
      strictPort: true,
      https,
      headers: securityHeaders,
    },
  };
});
