import { parseView, parseTags } from '@/lib/feed'
import { ProtectedPage } from '@/components/ProtectedPage'
import VulnerabilitiesPage from '@/views/VulnerabilitiesPage'

export default async function Page({ searchParams }: {
  searchParams: Promise<{ q?: string | string[]; tag?: string | string[]; view?: string | string[] }>
}) {
  const { q, view, tag } = await searchParams
  const tags = parseTags(tag)
  const mode = parseView(view)
  const query = typeof q === 'string' ? q.trim().slice(0, 200) : ''
  return <ProtectedPage><VulnerabilitiesPage key={JSON.stringify([mode, query, tags])} tags={tags} view={mode} initialQuery={query} /></ProtectedPage>
}
