'use client'

import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ArrowLeft, ExternalLink, FileJson, History, RefreshCw, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { formatDate, StatusBadge } from '@/components/StatusBadge'
import { api, errorMessage } from '@/lib/api'
import type {
  IntelligenceSource,
  OffsetPage,
  SourceFetch,
  SourceItem,
  SourceItemDetail,
} from '@/types'

const PAGE_SIZE = 10
const emptyItems: OffsetPage<SourceItem> = { items: [], total: 0, limit: PAGE_SIZE, offset: 0 }
const emptyHistory: OffsetPage<SourceFetch> = { items: [], total: 0, limit: PAGE_SIZE, offset: 0 }

function externalUrl(value: string | null) {
  if (!value) return null
  try {
    const url = new URL(value)
    return ['https:', 'http:'].includes(url.protocol) ? url.toString() : null
  } catch {
    return null
  }
}

function duration(value: number) {
  if (value < 1000) return `${value} мс`
  return `${(value / 1000).toFixed(1)} с`
}

function Pagination({ page, onOffset }: { page: OffsetPage<unknown>; onOffset: (offset: number) => void }) {
  if (page.total === 0) return null
  const from = Math.min(page.offset + 1, page.total)
  const to = Math.min(page.offset + page.items.length, page.total)
  return <div className="flex flex-col gap-3 border-t border-border pt-4 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
    <span>Показано {from}–{to} из {page.total}</span>
    <div className="flex gap-2">
      <Button type="button" size="sm" variant="outline" disabled={page.offset === 0} onClick={() => onOffset(Math.max(0, page.offset - PAGE_SIZE))}>Назад</Button>
      <Button type="button" size="sm" variant="outline" disabled={to >= page.total} onClick={() => onOffset(page.offset + PAGE_SIZE)}>Далее</Button>
    </div>
  </div>
}

export function SourceDetailsDialog({ source, onClose }: { source: IntelligenceSource; onClose: () => void }) {
  const [tab, setTab] = useState('items')
  const [items, setItems] = useState<OffsetPage<SourceItem>>(emptyItems)
  const [history, setHistory] = useState<OffsetPage<SourceFetch>>(emptyHistory)
  const [itemsOffset, setItemsOffset] = useState(0)
  const [historyOffset, setHistoryOffset] = useState(0)
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [detail, setDetail] = useState<SourceItemDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)

  const loadItems = useCallback(async () => {
    setLoading(true); setError('')
    try {
      const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(itemsOffset) })
      if (query) params.set('q', query)
      setItems(await api.get<OffsetPage<SourceItem>>(`/sources/${source.id}/items?${params}`))
    } catch (err) { setError(errorMessage(err)) }
    finally { setLoading(false) }
  }, [itemsOffset, query, source.id])

  const loadHistory = useCallback(async () => {
    setLoading(true); setError('')
    try {
      const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(historyOffset) })
      if (status) params.set('status', status)
      setHistory(await api.get<OffsetPage<SourceFetch>>(`/sources/${source.id}/history?${params}`))
    } catch (err) { setError(errorMessage(err)) }
    finally { setLoading(false) }
  }, [historyOffset, source.id, status])

  useEffect(() => { if (tab === 'items') void loadItems() }, [loadItems, tab])
  useEffect(() => { if (tab === 'history') void loadHistory() }, [loadHistory, tab])

  function applySearch(event: FormEvent) {
    event.preventDefault()
    const next = search.trim()
    setItemsOffset(0)
    if (next === query && itemsOffset === 0) void loadItems()
    else setQuery(next)
  }

  async function openDetail(item: SourceItem) {
    setDetailLoading(true); setError('')
    try { setDetail(await api.get<SourceItemDetail>(`/sources/${source.id}/items/${item.id}`)) }
    catch (err) { setError(errorMessage(err)) }
    finally { setDetailLoading(false) }
  }

  const refresh = () => { if (tab === 'items') void loadItems(); else void loadHistory() }
  const detailUrl = externalUrl(detail?.canonical_url || null)

  return <Dialog open onOpenChange={(open) => !open && onClose()}>
    <DialogContent className="flex max-h-[90dvh] min-w-0 flex-col overflow-hidden border-border bg-popover sm:max-w-4xl">
      <DialogHeader className="shrink-0 pr-8">
        <DialogTitle>{detail ? detail.external_id : 'Данные источника'}</DialogTitle>
        <DialogDescription className="break-words">{source.name} · <span className="mono">{source.type}</span></DialogDescription>
      </DialogHeader>
      {detail ? <div className="min-h-0 space-y-4 overflow-y-auto pr-1">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button type="button" size="sm" variant="outline" onClick={() => setDetail(null)}><ArrowLeft className="mr-2 h-4 w-4" />К списку записей</Button>
          {detailUrl && <a href={detailUrl} target="_blank" rel="noreferrer" className="inline-flex h-9 items-center gap-2 rounded-md border border-border px-3 text-xs text-primary hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">Официальная запись<ExternalLink className="h-3.5 w-3.5" /></a>}
        </div>
        <dl className="grid gap-3 rounded-md border border-border p-4 text-xs sm:grid-cols-2">
          <div><dt className="text-muted-foreground">Получено</dt><dd className="mt-1">{formatDate(detail.fetched_at)}</dd></div>
          <div><dt className="text-muted-foreground">Опубликовано источником</dt><dd className="mt-1">{formatDate(detail.source_published_at)}</dd></div>
          <div><dt className="text-muted-foreground">Изменено источником</dt><dd className="mt-1">{formatDate(detail.source_modified_at)}</dd></div>
          <div><dt className="text-muted-foreground">Язык</dt><dd className="mono mt-1">{detail.language}</dd></div>
          <div className="min-w-0 sm:col-span-2"><dt className="text-muted-foreground">Content hash</dt><dd className="mono mt-1 break-all">{detail.content_hash}</dd></div>
        </dl>
        <section><h3 className="mb-2 text-xs font-semibold">Текст записи</h3><p className="whitespace-pre-wrap break-words rounded-md border border-border bg-card p-4 text-sm leading-6">{detail.content_text || 'Текст отсутствует'}</p></section>
        <section className="min-w-0"><h3 className="mb-2 flex items-center gap-2 text-xs font-semibold"><FileJson className="h-4 w-4" />Raw payload</h3><pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border bg-card p-4 font-mono text-[11px] leading-5 text-muted-foreground">{JSON.stringify(detail.raw_payload, null, 2)}</pre><p className="mt-2 text-[11px] text-muted-foreground">Внешние данные показаны как текст и не исполняются.</p></section>
      </div> : <>
        <Tabs value={tab} onValueChange={(value) => { setError(''); setTab(value) }} className="min-h-0 flex-1 gap-3">
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2">
            <TabsList className="w-full sm:w-auto"><TabsTrigger value="items" className="min-h-9 flex-1 sm:flex-none">Записи</TabsTrigger><TabsTrigger value="history" className="min-h-9 flex-1 sm:flex-none">История запусков</TabsTrigger></TabsList>
            <Button type="button" size="sm" variant="outline" onClick={refresh} disabled={loading}><RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Обновить</Button>
          </div>
          <TabsContent value="items" className="min-h-0 space-y-4 overflow-y-auto pr-1">
            <form onSubmit={applySearch} className="flex flex-col gap-2 sm:flex-row">
              <Label htmlFor="source-item-search" className="sr-only">Поиск по записям источника</Label>
              <div className="relative min-w-0 flex-1"><Search className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" /><Input id="source-item-search" value={search} maxLength={200} onChange={(event) => setSearch(event.target.value)} placeholder="CVE, GHSA, URL или текст" className="h-10 pl-9" /></div>
              <Button type="submit" variant="secondary">Найти</Button>
              {query && <Button type="button" variant="ghost" onClick={() => { setSearch(''); setQuery(''); setItemsOffset(0) }}>Сбросить</Button>}
            </form>
            {error && <div role="alert" className="rounded-md border border-destructive/40 p-3 text-xs text-[#f3a49e]">{error}</div>}
            {loading ? <div className="space-y-3">{[1, 2, 3].map((item) => <Skeleton key={item} className="h-24 w-full" />)}</div> : items.items.length === 0 ? <div className="py-12 text-center"><FileJson className="mx-auto mb-3 h-7 w-7 text-muted-foreground" /><p className="text-sm">{query ? 'По запросу ничего не найдено' : 'Записи ещё не получены'}</p></div> : <div className="space-y-3">{items.items.map((item) => {
              const url = externalUrl(item.canonical_url)
              return <article key={item.id} className="min-w-0 rounded-md border border-border bg-card p-4">
                <div className="flex min-w-0 flex-wrap items-start justify-between gap-2"><button type="button" onClick={() => void openDetail(item)} disabled={detailLoading} className="min-w-0 break-all text-left font-mono text-xs font-semibold text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">{item.external_id}</button>{url && <a href={url} target="_blank" rel="noreferrer" aria-label={`Открыть официальную запись ${item.external_id}`} className="rounded p-1 text-muted-foreground hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"><ExternalLink className="h-4 w-4" /></a>}</div>
                <p className="mt-2 line-clamp-3 break-words text-xs leading-5 text-muted-foreground">{item.content_preview || 'Текст отсутствует'}</p>
                <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground"><span>Получено: {formatDate(item.fetched_at)}</span><span>Опубликовано: {formatDate(item.source_published_at)}</span></div>
              </article>
            })}</div>}
            {!loading && <Pagination page={items} onOffset={setItemsOffset} />}
          </TabsContent>
          <TabsContent value="history" className="min-h-0 space-y-4 overflow-y-auto pr-1">
            <div className="flex items-center gap-3"><Label htmlFor="source-history-status" className="shrink-0 text-xs">Статус</Label><select id="source-history-status" value={status} onChange={(event) => { setStatus(event.target.value); setHistoryOffset(0) }} className="h-10 rounded-md border border-input bg-background px-3 text-sm"><option value="">Все запуски</option><option value="SUCCEEDED">Завершено</option><option value="FAILED">Ошибка</option><option value="RUNNING">Выполняется</option></select></div>
            {error && <div role="alert" className="rounded-md border border-destructive/40 p-3 text-xs text-[#f3a49e]">{error}</div>}
            {loading ? <div className="space-y-3">{[1, 2, 3].map((item) => <Skeleton key={item} className="h-24 w-full" />)}</div> : history.items.length === 0 ? <div className="py-12 text-center"><History className="mx-auto mb-3 h-7 w-7 text-muted-foreground" /><p className="text-sm">Запусков с таким статусом нет</p></div> : <div className="space-y-3">{history.items.map((item) => <article key={item.id} className="rounded-md border border-border bg-card p-4">
              <div className="flex flex-wrap items-center justify-between gap-2"><StatusBadge status={item.status} /><span className="text-xs text-muted-foreground">{formatDate(item.started_at)}</span></div>
              <div className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-5"><div><div className="text-muted-foreground">HTTP</div><div className="mono mt-1">{item.http_status ?? '—'}</div></div><div><div className="text-muted-foreground">Получено</div><div className="mono mt-1">{item.items_received}</div></div><div><div className="text-muted-foreground">Новых</div><div className="mono mt-1">{item.items_created}</div></div><div><div className="text-muted-foreground">Обновлено</div><div className="mono mt-1">{item.items_updated}</div></div><div><div className="text-muted-foreground">Длительность</div><div className="mono mt-1">{duration(item.duration_ms)}</div></div></div>
              {item.error && <p className="mt-3 whitespace-pre-wrap break-words rounded bg-destructive/10 p-2 text-[11px] leading-5 text-[#f3a49e]">{item.error}</p>}
            </article>)}</div>}
            {!loading && <Pagination page={history} onOffset={setHistoryOffset} />}
          </TabsContent>
        </Tabs>
      </>}
    </DialogContent>
  </Dialog>
}
