/* eslint-disable react-refresh/only-export-components */
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

const normalizedPath = window.location.pathname.replace(/\/+$/, '') || '/'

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
          повторите вход с сертификатом admin1.
        </p>
        <button type="button" onClick={() => window.location.replace('/')}>
          Повторить вход
        </button>
      </section>
    </main>
  )
}

if (normalizedPath === '/') {
  const loginUrl = new URL(
    import.meta.env.VITE_API_URL ?? 'https://localhost:3000',
  )
  if (loginUrl.hostname === 'localhost') {
    loginUrl.hostname = '127.0.0.1'
  }
  loginUrl.pathname = '/ldap/login'
  loginUrl.search = ''
  loginUrl.hash = ''
  window.location.replace(loginUrl.toString())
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
