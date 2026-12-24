'use client'

import { useEffect, type ReactNode } from 'react'
import { usePathname, useRouter } from 'next/navigation'
import { LoaderCircle } from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import { AppShell } from '@/components/AppShell'

export function ProtectedPage({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth()
  const router = useRouter()
  const pathname = usePathname() || '/'

  useEffect(() => {
    if (!loading && !user) router.replace(`/login?next=${encodeURIComponent(pathname + window.location.search)}`)
  }, [loading, user, router, pathname])

  if (loading || !user) return <div className="flex min-h-dvh items-center justify-center bg-background"><LoaderCircle className="h-7 w-7 animate-spin text-primary" /><span className="sr-only">Загрузка</span></div>
  return <AppShell>{children}</AppShell>
}
