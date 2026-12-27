'use client'

import { SourceLinks } from '@/components/SourceLinks'
import { useEffect, useState } from 'react'
import { useAuth } from '@/hooks/useAuth'
import { api, errorMessage, request } from '@/lib/api'
import { Button } from '@/components/ui/button'
import { formatDate } from '@/components/StatusBadge'
import { toast } from 'sonner'

import type { Citation } from '@/lib/references'

import { SignalAssessment, DecisionBadge, DecisionOptions, type Assessment } from '@/components/SignalAssessment'
import { leadTime } from '@/lib/signals'

type Report = Assessment & {
  id: string; modified: string; published: string; name: string; author: string | null
  description: string; products: string[]; confidence: number | null; reviewed: boolean
  references?: Citation[]
  has_onion?: boolean
  evidence?: (Citation & {cve: string})[]
  matches: { id: string; sources: string[]; kev: boolean }[]
}
type Page = { items: Report[]; total: number }
type Stats = { created: number; updated: number; ignored: number; revoked: number }

export function StixInbox({early = false}: {early?: boolean}) {
  const { user } = useAuth()
  return user?.permissions.includes('source:write') ? <Inbox early={early} /> : null
}

function Inbox({early}: {early: boolean}) {
  const [decision, setDecision] = useState('')
  const [scope, setScope] = useState('all')
  const [offset, setOffset] = useState(0)
  const [pending, setPending] = useState(!early)
  const [page, setPage] = useState<Page>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)

  useEffect(() => {
    let active = true
    async function refresh() {
      try {
        const data = await api.get<Page>(`/stix/reports?offset=${offset}&pending=${pending}&scope=${scope}&early=${early}${decision ? '&decision='+decision : ''}`)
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
  }, [offset, pending, revision, scope, decision, early])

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
    setScope('all')
    setDecision('')
    setPending(!early)
  }

  return <section className="panel space-y-4 p-5" aria-label={early ? 'Ранние сигналы' : 'Отчёты STIX'}>
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="font-semibold" aria-live="polite">{early ? 'Сигналы' : pending ? 'На проверке' : 'Все отчёты'} · STIX 2.1 · {page?.total ?? '…'}</h2>
        <p className="text-xs text-muted-foreground">Локальный импорт JSON до 1 МиБ. Содержимое отчётов остаётся в MSTI.</p>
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
      {early && <select aria-label="Решение аналитика" className="rounded border bg-background p-2" value={decision}
        onChange={event => { setDecision(event.target.value); setOffset(0); setPage(undefined) }}>
        <option value="">Все решения</option><DecisionOptions />
      </select>}
      <select aria-label="Фильтр отчётов"  className="rounded border bg-background p-2" value={scope}
        onChange={event => { setScope(event.target.value); setOffset(0); setPage(undefined) }}>
        <option value="all">Все типы</option><option value="no_cve">Без CVE</option><option value="onion">С Onion-ссылками</option>
      </select>
      <label><input type="checkbox" checked={pending} onChange={() => {
        setPending(!pending); setOffset(0); setPage(undefined)
      }} /> Только непросмотренные</label>
      <Button size="sm" variant="outline" onClick={() => setRevision(n => n + 1)}>Обновить отчёты</Button>
      {error && <span role="alert">{error}</span>}
    </div>
    {page?.total === 0 && <p className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">Нет записей. Измените фильтры или загрузите файл STIX.</p>}
    {page?.items.map(r => <details key={r.id + r.modified} className="border-t pt-3 text-sm">
      <summary className="cursor-pointer break-words">
        {early && <DecisionBadge value={r.decision} />}
        {r.name} · {formatDate(r.published)} {r.reviewed && '· Просмотрено'}
        {r.products.length > 0 && ' · ' + r.products.join(', ')}
        {r.has_onion && ' · 🧅 Onion-ссылка'}
        {!r.matches.length ? ' · Без CVE' : r.matches.some(m => m.sources.length) ? ' · Есть совпадения CVE' : ' · Пока нет совпадений'}
        {r.matches.some(m => m.kev) && ' · Есть CVE из KEV'}
      </summary>
      <div className="mt-3 space-y-2 break-words text-xs">
        {early && <SignalAssessment key={r.revision} item={r} busy={busy} save={value => void update(async () => {
          await api.post(`/stix/reports/${r.id}/decision?modified=${encodeURIComponent(r.modified)}&revision=${r.revision}&decision=${value}`)
          toast.success('Решение сохранено')
        })} />}
        <p>Автор по данным файла · {r.author || 'не указан'} · Оценка автора · {r.confidence == null ? 'нет' : r.confidence + '/100'}</p>
        <p className="whitespace-pre-wrap">{r.description}</p>
        <SourceLinks links={r.references} />
        {!r.matches.length && <p>Идентификатор CVE не указан</p>}
        {r.matches.map(m => {
          const links = r.evidence?.filter(link => link.cve === m.id) ?? []
          const first = links.find(link => link.published_at)?.published_at
          const lead = leadTime(r.published,first)
          const received = leadTime(r.imported,first)
          return <section key={m.id} className="space-y-2 border-l-2 pl-3">
            <h4 className="font-semibold">{m.id} · {m.sources.length ? 'Источников в MSTI — ' + m.sources.length : 'Нет совпадений в базе'}</h4>
            {lead && <p>По датам публикаций отчёт опережает первую запись со ссылкой на {lead}.</p>}
            {early && received && <p>Текущая версия поступила в MSTI раньше этой публикации на {received}.</p>}
            {early && m.kev && <p className="font-medium text-red-700 dark:text-red-300">CISA KEV · эксплуатация этой CVE зафиксирована</p>}
            {early && r.fixes?.[m.id]?.map((fix,index) => <p key={index} className="text-green-700 dark:text-green-300">
              {fix.product || m.id} · {fix.fixed ? 'Исправлено в версии ' + fix.fixed : 'Указано наличие исправления'}
            </p>)}
            <SourceLinks links={links} kinds={m.sources} />
          </section>
        })}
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
