'use client'

import { useEffect } from 'react'
import { useRouter } from 'next/navigation'
import Login from '@/views/Login'
import { useAuth } from '@/hooks/useAuth'

export default function LoginPage() {
  const { user, loading } = useAuth()
  const router = useRouter()
  useEffect(() => { if (!loading && user) router.replace('/') }, [user, loading, router])
  return <Login />
}
