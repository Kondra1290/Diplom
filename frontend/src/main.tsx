/* eslint-disable react-refresh/only-export-components */
import { StrictMode, useCallback } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

const normalizedPath = window.location.pathname.replace(/\/+$/, '') || '/'

function trustedDeviceAuthenticationUrl(): string {
  const agentUrl = import.meta.env.VITE_TRUSTED_WORKSTATION_AGENT_URL as
    | string
    | undefined
  if (agentUrl) return agentUrl
  return 'https://localhost:3546/device-auth/start'
}

function CertificateLoginPage() {
  const sessionExpired =
    new URLSearchParams(window.location.search).get('reason') ===
    'trusted-session-expired'
  const beginLogin = useCallback((): void => {
    window.location.assign(trustedDeviceAuthenticationUrl())
  }, [])

  return (
    <main className="login-choice-shell">
      <section
        className="login-choice-panel login-verification"
        aria-live="polite"
      >
        <div className="login-choice-brand" aria-hidden="true">
          PM
        </div>
        <p className="eyebrow">Устройство и сертификат пользователя</p>
        <h1>Вход в систему</h1>
        {sessionExpired && (
          <p className="login-session-notice" role="status">
            Сессия доверенного рабочего места завершена. Подтвердите устройство
            и сертификат пользователя, чтобы продолжить работу.
          </p>
        )}
        <p>
          Локальный агент автоматически подтвердит сертификат этого рабочего
          места. Затем выберите сертификат текущего пользователя или Рутокен.
        </p>
        <button type="button" onClick={() => void beginLogin()}>
          Проверить устройство и войти
        </button>
      </section>
    </main>
  )
}

function TokenRequiredPage() {
  return (
    <main className="login-choice-shell">
      <section className="login-choice-panel login-verification">
        <div className="login-choice-brand" aria-hidden="true">
          PM
        </div>
        <p className="eyebrow">Аппаратная аутентификация</p>
        <h1>Рутокен отключён</h1>
        <p>
          Доступ к консоли управления прекращён. Подключите Рутокен Lite и
          повторите вход с аппаратным сертификатом привязанного администратора.
        </p>
        <button type="button" onClick={() => window.location.replace('/')}>
          Повторить вход
        </button>
      </section>
    </main>
  )
}

if (normalizedPath === '/') {
  createRoot(document.getElementById('root')!).render(<CertificateLoginPage />)
} else if (normalizedPath === '/token-required') {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <TokenRequiredPage />
    </StrictMode>,
  )
} else {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
}
