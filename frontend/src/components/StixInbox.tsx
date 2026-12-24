'use client'

import { useEffect, useState } from 'react'
import { useAuth } from '@/hooks/useAuth'
import { api, errorMessage, request } from '@/lib/api'
import { Button } from '@/components/ui/button'
import { formatDate } from '@/components/StatusBadge'
import { toast } from 'sonner'

type Report = {
  id: string; modified: string; published: string; name: string; author: string | null
  description: string; products: string[]; confidence: number | null; reviewed: boolean
  matches: { id: string; sources: string[]; kev: boolean }[]
}
type Page = { items: Report[]; total: number }
type Stats = { created: number; updated: number; ignored: number; revoked: number }

export function StixInbox() {
  const { user } = useAuth()
  return user?.permissions.includes('source:write') ? <Inbox /> : null
}

function Inbox() {
  const [offset, setOffset] = useState(0)
  const [pending, setPending] = useState(true)
  const [page, setPage] = useState<Page>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)

  useEffect(() => {
    let active = true
    async function refresh() {
      try {
        const data = await api.get<Page>(`/stix/reports?offset=${offset}&pending=${pending}`)
        if (!active) return
        if (!data.items.length && offset) { setOffset(0); return }
        setPage(data)
        setError('')
      } catch (err) {
        if (active) { setError(errorMessage(err)); setPage(undefined) }
      }
    }
    void refresh()
    const timer = window.setInterval(refresh, 60000)
    return () => { active = false; clearInterval(timer) }
  }, [offset, pending, revision])

  async function update(action: () => Promise<void>) {
    setBusy(true)
    try { await action() }
    catch (err) { toast.error(errorMessage(err)) }
    finally { setBusy(false); setRevision(n => n + 1) }
  }

  async function upload(file: File) {
    if (file.size > 1048576) throw new Error('Максимальный размер файла 1 МиБ')
    const stats = await request<Stats>('/stix/import', {
      method: 'POST', body: file, headers: { 'Content-Type': 'application/stix+json' },
    })
    toast.success(`Добавлено ${stats.created} · Обновлено ${stats.updated} · Пропущено ${stats.ignored} · Отозвано среди добавленных и обновлённых ${stats.revoked}`)
    setOffset(0)
    setPending(true)
  }

  return <section className="panel space-y-4 p-5" aria-label="Отчёты STIX">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="font-semibold" aria-live="polite">{pending ? 'На проверке' : 'Все отчёты'} · STIX 2.1 · {page?.total ?? '…'}</h2>
        <p className="text-xs text-muted-foreground">Локальный импорт JSON до 1 МиБ. Без отправки в Telegram.</p>
      </div>
      <label className="text-xs">Загрузить Bundle
        <input type="file" accept=".json,.stix,application/json,application/stix+json" disabled={busy}
          className="ml-3 max-w-60 file:cursor-pointer file:text-primary"
          onChange={e => {
            const file = e.target.files?.[0]
            e.target.value = ''
            if (file) void update(() => upload(file))
          }} />
      </label>
    </div>
    <div className="flex flex-wrap items-center gap-3 text-xs">
      <label><input type="checkbox" checked={pending} onChange={() => {
        setPending(!pending); setOffset(0); setPage(undefined)
      }} /> Только непросмотренные</label>
      <Button size="sm" variant="outline" onClick={() => setRevision(n => n + 1)}>Обновить отчёты</Button>
      {error && <span role="alert">{error}</span>}
    </div>
    {page?.items.map(r => <details key={r.id + r.modified} className="border-t pt-3 text-sm">
      <summary className="cursor-pointer break-words">
        {r.name} · {formatDate(r.published)} {r.reviewed && '· Просмотрено'}
        {r.products.length > 0 && ' · ' + r.products.join(', ')}
        {r.matches.some(m => m.kev) && ' · Есть CVE из KEV'}
      </summary>
      <div className="mt-3 space-y-2 break-words text-xs">
        <p>Автор по данным файла · {r.author || 'не указан'} · Оценка автора · {r.confidence == null ? 'нет' : r.confidence + '/100'}</p>
        <p className="whitespace-pre-wrap">{r.description}</p>
        {!r.matches.length && <p>Идентификатор CVE не указан</p>}
        {r.matches.map(m => <p key={m.id}>{m.id} · {m.sources.join(', ') || 'Нет совпадений в базе'}</p>)}
        <p className="text-muted-foreground">Совпадение CVE не подтверждает весь отчёт. KEV отмечает ранее зафиксированную эксплуатацию конкретной CVE.</p>
        {!r.reviewed && <Button size="sm" disabled={busy} onClick={() => void update(async () => {
          await api.post(`/stix/reports/${r.id}/review?modified=${encodeURIComponent(r.modified)}`)
        })}>Отметить просмотренным</Button>}
      </div>
    </details>)}
    {page && page.total > 10 && <div className="flex items-center gap-3 text-xs">
      <Button disabled={!offset} size="sm" onClick={() => setOffset(offset - 10)}>Назад</Button>
      {offset + 1}–{offset + page.items.length} из {page.total}
      <Button disabled={offset + 10 >= page.total} size="sm" onClick={() => setOffset(offset + 10)}>Далее</Button>
    </div>}
  </section>
}
