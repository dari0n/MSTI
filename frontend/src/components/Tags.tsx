'use client'

import { useWorkspace } from '@/components/Workspace'
import { tagStyle } from '@/lib/workspace'
import Link from 'next/link'
import { useEffect, useState } from 'react'
import { Tags } from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import { api, errorMessage } from '@/lib/api'
import { feedUrl, type FeedView } from '@/lib/feed'
import type { VulnerabilityTag } from '@/types'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

type Filter = { view: FeedView; search: string; tags: string[] }
type CatalogEntry = { key: string; label: string; count: number }
const chip = 'inline-flex items-center gap-1 rounded-md bg-primary/10 px-2 py-1 text-xs text-primary hover:bg-primary/20'

function TagLink({ filter, label, count }: { filter: Filter; label: string; count?: number }) {
  const { view, search, tags } = filter
  const style=tagStyle(useWorkspace().prefs.colors,label)
  const rest = tags.filter(t => t.toLowerCase() !== label.toLowerCase())
  const active = rest.length < tags.length
  const name = <span className="break-all">#{label}</span>
  if (!active && tags.length >= 8) return <span style={style} className={chip} title="Сначала снимите один тег">{name}</span>
  return <Link style={style} prefetch={false} className={chip} aria-label={(active ? 'Снять фильтр ' : 'Выбрать тег ') + label}
    href={feedUrl(view, search, active ? rest : [...tags, label])}>
    {name}{count !== undefined && <span className="tabular-nums opacity-80">{count}</span>}
    {active && ' ×'}
  </Link>
}

export function TagFilter(filter: Filter) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [entries, setEntries] = useState<CatalogEntry[]>([])
  const [status, setStatus] = useState('')
  useEffect(() => {
    if (!open) return
    let live = true
    const timer = setTimeout(async () => {
      try {
        const data = await api.get<CatalogEntry[]>('/vulnerability-tags?' + new URLSearchParams({ q: query }))
        if (live) {
          setEntries(data)
          setStatus(data.length ? '' : 'Теги не найдены')
        }
      } catch (err) { if (live) setStatus(errorMessage(err)) }
    }, 180)
    return () => { live = false; clearTimeout(timer) }
  }, [open, query])
  return <div className="space-y-2">
    <div className="flex flex-wrap items-center gap-2">
      <Button data-tour="tags" size="sm" variant="outline" aria-expanded={open} onClick={() => { setStatus('Загрузка…'); setOpen(!open) }}>
        <Tags size={15} className="mr-2" />Теги
      </Button>
      {filter.tags.map(label => <TagLink key={label} filter={filter} label={label} />)}
      {filter.tags.length > 0 && <Link className="text-xs text-muted-foreground hover:underline" href={feedUrl(filter.view, filter.search)}>Сбросить теги</Link>}
    </div>
    {open && <div className="panel space-y-3 p-4">
      <Input maxLength={120} placeholder="Продукт или компонент" aria-label="Поиск тегов" value={query}
        onChange={e => { setQuery(e.target.value); setStatus('Загрузка…') }} />
      <p className="text-xs text-muted-foreground">Совпадение по всем тегам · выбрано {filter.tags.length} из 8 · числа по всей базе</p>
      <div aria-live="polite" className="flex flex-wrap gap-2 text-xs">
        {status || entries.map(t => <TagLink key={t.key} filter={filter} label={t.label} count={t.count} />)}
      </div>
    </div>}
  </div>
}

export function TagList({ items, more, ...filter }: Filter & { items: VulnerabilityTag[]; more: () => void }) {
  if (!items.length) return null
  return <div className="mt-2 flex flex-wrap gap-1">
    {items.slice(0, 3).map(t => <TagLink filter={filter} label={t.label} key={t.key} />)}
    {items.length > 3 && <button className="text-xs hover:underline" onClick={more}>Ещё {items.length - 3}</button>}
  </div>
}

export function TagEditor({ items, id, update, ...filter }: Filter & {
  items: VulnerabilityTag[]; id: string; update: (tags: VulnerabilityTag[]) => void
}) {
  const canEdit = useAuth().user?.permissions.includes('source:write')
  const [label, setLabel] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function save(value: string, remove = false) {
    setBusy(true)
    setError('')
    try {
      const method = remove ? api.delete : api.post
      update(await method<VulnerabilityTag[]>('/vulnerabilities/' + id + '/tags', { label: value }))
      if (!remove) setLabel('')
    } catch (err) { setError(errorMessage(err)) }
    finally { setBusy(false) }
  }
  if (!canEdit && !items.length) return null
  return <section className="space-y-2">
    <h3 className="field-label">Что затронуто</h3>
    <div className="flex flex-wrap gap-2">
      {items.map(t => <div key={t.key} className="flex items-center gap-1">
        <TagLink filter={filter} label={t.label} />
        <span className="text-[10px] text-muted-foreground">{t.product ? (t.manual ? 'источник и команда' : 'источник') : 'команда'}</span>
        {canEdit && t.manual && <button type="button" disabled={busy} className="px-1 hover:text-destructive"
          aria-label={'Удалить ручной тег ' + t.label} onClick={() => save(t.label, true)}>×</button>}
      </div>)}
    </div>
    {canEdit && <form className="flex gap-2" onSubmit={e => { e.preventDefault(); void save(label) }}>
      <Input aria-label="Общий тег" placeholder="Тег для всей команды, например OWA" maxLength={120}
        disabled={busy} value={label} onChange={e => setLabel(e.target.value)} />
      <Button type="submit" variant="outline" disabled={busy || !label.trim()}>Добавить</Button>
    </form>}
    {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
  </section>
}
