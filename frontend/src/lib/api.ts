export class ApiError extends Error {
  status: number
  code: string

  constructor(status: number, code: string, message: string) {
    super(message)
    this.status = status
    this.code = code
  }
}

let csrfToken = ''

export function setCsrfToken(token: string) {
  csrfToken = token
}

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || 'GET').toUpperCase()
  const headers = new Headers(init.headers)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  if (!['GET', 'HEAD'].includes(method) && !['/auth/login', '/auth/register'].includes(path) && csrfToken) {
    headers.set('X-CSRF-Token', csrfToken)
  }
  const response = await fetch(`/api/v1${path}`, {
    ...init,
    method,
    headers,
    credentials: 'same-origin',
  })
  if (response.ok && (method === 'HEAD' || response.status === 204 || response.status === 205)) return undefined as T
  const data = await response.json().catch(() => {
    if (response.ok) throw new ApiError(response.status,'INVALID_RESPONSE','Сервер вернул некорректный ответ. Обновите страницу.')
    return null
  })
  if (!response.ok) {
    const credentialErrors = ['/auth/login', '/auth/register', '/auth/mfa/verify', '/auth/mfa/confirm', '/auth/mfa/reset']
    if (response.status === 401 && !credentialErrors.includes(path)) {
      window.dispatchEvent(new Event('mailsec:unauthorized'))
    }
    const detail = data?.detail ?? data?.message
    const message = Array.isArray(detail) ? detail.slice(0, 3).map(issue => {
      const field = Array.isArray(issue?.loc) ? issue.loc.slice(1).join('.') : ''
      return typeof issue?.msg === 'string' ? [field,issue.msg].filter(Boolean).join(' — ') : ''
    }).filter(Boolean).join(' · ') : typeof detail === 'string' ? detail : ''
    throw new ApiError(response.status, data?.code || 'HTTP_ERROR', message || 'Ошибка запроса')
  }
  return data as T
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown, headers?: HeadersInit) =>
    request<T>(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body), headers }),
  patch: <T>(path: string, body: unknown, headers?: HeadersInit) =>
    request<T>(path, { method: 'PATCH', body: JSON.stringify(body), headers }),
  delete: <T>(path: string, body: unknown) =>
    request<T>(path, { method: 'DELETE', body: JSON.stringify(body) }),
}

export function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'Неизвестная ошибка'
}
