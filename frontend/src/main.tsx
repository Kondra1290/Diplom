/* eslint-disable react-refresh/only-export-components */
import { StrictMode, useCallback, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

const normalizedPath = window.location.pathname.replace(/\/+$/, '') || '/'

interface LoginIdentity {
  canManageSystem: boolean
  canApproveAccess: boolean
}

function authenticationUrl(path: string): string {
  const url = new URL(
    import.meta.env.VITE_API_URL ?? 'https://localhost:3000',
  )
  if (url.hostname === 'localhost') {
    url.hostname = '127.0.0.1'
  }
  url.pathname = path
  url.search = ''
  url.hash = ''
  return url.toString()
}

function consolePath(identity: LoginIdentity): string {
  if (identity.canManageSystem) return '/ldap/admin-console'
  if (identity.canApproveAccess) return '/ldap/approver-console'
  return '/ldap/access-console'
}

function CertificateLoginPage() {
  const [isChecking, setIsChecking] = useState(false)
  const [error, setError] = useState<string>()
  const attemptNumberRef = useRef(0)
  const abortControllerRef = useRef<AbortController | undefined>(undefined)

  const beginLogin = useCallback(async (): Promise<void> => {
    const attemptNumber = attemptNumberRef.current + 1
    attemptNumberRef.current = attemptNumber
    abortControllerRef.current?.abort()

    const abortController = new AbortController()
    abortControllerRef.current = abortController

    setIsChecking(true)
    setError(undefined)

    try {
      const verificationUrl = new URL(authenticationUrl('/ldap/me'))
      verificationUrl.searchParams.set('attempt', crypto.randomUUID())
      const response = await fetch(verificationUrl, {
        cache: 'no-store',
        headers: { Accept: 'application/json' },
        signal: abortController.signal,
      })

      if (!response.ok) {
        const payload = (await response.json().catch(() => undefined)) as
          | { message?: string | string[] }
          | undefined
        const message = Array.isArray(payload?.message)
          ? payload.message.join(' ')
          : payload?.message
        throw new Error(message ?? `Проверка завершилась с ошибкой HTTP ${response.status}.`)
      }

      const identity = (await response.json()) as LoginIdentity
      window.location.replace(authenticationUrl(consolePath(identity)))
    } catch (loginError: unknown) {
      if (attemptNumber !== attemptNumberRef.current) return

      setError(
        loginError instanceof DOMException && loginError.name === 'AbortError'
          ? 'Предыдущая проверка сертификата остановлена. Нажмите «Повторить вход», чтобы создать новый запрос.'
          : loginError instanceof TypeError
          ? 'Проверка сертификата была отменена или Рутокен недоступен. Подключите Рутокен, дождитесь его определения системой и нажмите «Повторить вход». Перезагружать страницу не требуется.'
          : loginError instanceof Error
            ? loginError.message
            : 'Не удалось проверить клиентский сертификат.',
      )
    } finally {
      if (attemptNumber === attemptNumberRef.current) {
        abortControllerRef.current = undefined
        setIsChecking(false)
      }
    }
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
        <p className="eyebrow">Аутентификация по сертификату</p>
        <h1>{isChecking ? 'Проверяем сертификат' : 'Вход в систему'}</h1>
        {isChecking ? (
          <p>
            Выберите сертификат. Если его закрытый ключ находится на Рутокене,
            подключите устройство и введите его пароль.
          </p>
        ) : error ? (
          <div className="message error-message login-choice-error" role="alert">
            <strong>Вход не выполнен</strong>
            <p>{error}</p>
          </div>
        ) : (
          <p>
            Подключите Рутокен, дождитесь его определения системой и нажмите
            «Войти по сертификату».
          </p>
        )}
        <button type="button" onClick={() => void beginLogin()}>
          {isChecking || error ? 'Повторить вход' : 'Войти по сертификату'}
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
