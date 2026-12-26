'use client'

import Link from 'next/link'
import { useEffect, useState } from 'react'
import { Printer } from 'lucide-react'
import { ProtectedPage } from '@/components/ProtectedPage'
import { guide } from '@/lib/guide'
import { availableSections } from '@/lib/sections'
import { useAuth } from '@/hooks/useAuth'

export default function Page() {
  return <ProtectedPage><Guide /></ProtectedPage>
}

function Guide() {
  const { user } = useAuth()
  const [query, setQuery] = useState('')
  useEffect(() => {
    const target = document.getElementById(window.location.hash.slice(1))
    target?.scrollIntoView({ block: 'start' })
  }, [])
  const pages = availableSections(user?.permissions ?? [])
  const chapters = guide.filter(c => [c.title, ...c.steps, c.note].join(' ').toLowerCase().includes(query.toLowerCase().trim()))
  return <div className="grid items-start gap-6 xl:grid-cols-[235px_1fr]">
    <div className="space-y-3 print:hidden xl:sticky xl:top-6 xl:max-h-[calc(100dvh-3rem)] xl:overflow-auto">
      <button className="w-full rounded-lg bg-primary px-3 py-2 text-sm font-semibold text-primary-foreground" onClick={()=>window.dispatchEvent(new Event('msti:tour'))}>Повторить экскурсию</button>
      <input type="search" placeholder="Поиск по инструкции" aria-label="Поиск по инструкции"
        className="w-full rounded-lg border bg-card p-3 text-sm" value={query} onChange={e => setQuery(e.target.value)} />
      <nav aria-label="Содержание" className="flex flex-col gap-1">
        {chapters.map(c => <a className="rounded-md p-2 text-sm text-muted-foreground hover:bg-secondary hover:text-primary" key={c.id} href={'#' + c.id}>{c.title}</a>)}
      </nav>
      <button onClick={() => window.print()} className="flex items-center gap-2 p-2 text-sm text-primary"><Printer size={16}/>{query.trim() ? 'Печать найденного' : 'Печать'}</button>
    </div>
    <div className="max-w-3xl space-y-5">
      {!chapters.length && <p role="status">Ничего не найдено. <button className="text-primary" onClick={() => setQuery('')}>Сбросить поиск</button></p>}
      {chapters.map(c => {
        const page = pages.find(p => (p.to.slice(1) || 'overview') === c.id)
        return <article key={c.id} id={c.id} className="panel scroll-mt-5 p-5 target:border-primary sm:p-7">
          <h2 className="text-lg font-bold">{c.title}</h2>
          <ol className="my-4 list-decimal space-y-3 pl-5 text-sm leading-6 marker:text-primary">{c.steps.map(step => <li key={step} className="pl-2">{step}</li>)}</ol>
          <p className="border-l-2 border-primary/60 pl-4 text-sm leading-6 text-muted-foreground">{c.note}</p>
          {page && <Link className="mt-4 inline-block text-sm text-primary print:hidden" href={page.to}>Открыть «{page.label}» →</Link>}
        </article>
      })}
    </div>
  </div>
}
