'use client'

import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { api, setCsrfToken } from '@/lib/api'
import type { LoginResult, Session, User } from '@/types'

interface AuthValue {
  user: User | null
  loading: boolean
  login: (email: string, password: string) => Promise<LoginResult>
  verifyMfa: (code: string) => Promise<void>
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const unauthorized = () => { setCsrfToken(''); setUser(null) }
    window.addEventListener('mailsec:unauthorized', unauthorized)
    let loadingTimer: number | undefined
    if (window.location.pathname === '/login') {
      loadingTimer = window.setTimeout(() => setLoading(false), 0)
    } else {
      api.get<Session>('/auth/me')
        .then((session) => { setCsrfToken(session.csrf_token); setUser(session.user) })
        .catch(() => setUser(null))
        .finally(() => setLoading(false))
    }
    return () => {
      if (loadingTimer !== undefined) window.clearTimeout(loadingTimer)
      window.removeEventListener('mailsec:unauthorized', unauthorized)
    }
  }, [])

  async function login(email: string, password: string) {
    const result = await api.post<LoginResult>('/auth/login', { email, password })
    setCsrfToken(result.csrf_token)
    if (result.user) setUser(result.user)
    return result
  }

  async function verifyMfa(code: string) {
    const session = await api.post<Session>('/auth/mfa/verify', { code })
    setCsrfToken(session.csrf_token)
    setUser(session.user)
  }

  async function logout() {
    await api.post<void>('/auth/logout')
    setCsrfToken('')
    setUser(null)
  }

  return <AuthContext.Provider value={{ user, loading, login, verifyMfa, logout }}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) throw new Error('useAuth must be used inside AuthProvider')
  return context
}
