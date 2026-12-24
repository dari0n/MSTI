import { ProtectedPage } from '@/components/ProtectedPage'
import VulnerabilitiesPage from '@/views/VulnerabilitiesPage'

export default async function Page({ searchParams }: {
  searchParams: Promise<{ q?: string | string[] }>
}) {
  const { q } = await searchParams
  const query = typeof q === 'string' ? q.trim().slice(0, 200) : ''
  return <ProtectedPage><VulnerabilitiesPage key={query} initialQuery={query} /></ProtectedPage>
}
