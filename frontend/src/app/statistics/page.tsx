import { Suspense } from 'react'
import { ProtectedPage } from '@/components/ProtectedPage'
import Statistics from '@/components/statistics/Statistics'

export default function Page() {
  return <ProtectedPage><Suspense fallback={<p>Загрузка статистики…</p>}><Statistics /></Suspense></ProtectedPage>
}
