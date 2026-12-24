'use client'

import { useEffect } from 'react'
import { useRouter } from 'next/navigation'
import { restoreUrl } from '@/lib/workspace'
import { availableSections } from '@/lib/sections'
import Login from '@/views/Login'
import { useAuth } from '@/hooks/useAuth'

export default function LoginPage() {
  const { user, loading } = useAuth()
  const router = useRouter()
  useEffect(() => {
    if (loading || !user) return
    const next = new URLSearchParams(window.location.search).get('next') || '/'
    router.replace(restoreUrl(next, availableSections(user.permissions).map(section=>section.to)))
  }, [user, loading, router])
  return <Login />
}
