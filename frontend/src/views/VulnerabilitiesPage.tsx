'use client'

import { useCallback, useEffect, useState, type FormEvent } from 'react'
import Link from 'next/link'
import { toast } from 'sonner'
import { feedUrl, views, type FeedView } from '@/lib/feed'
import { useRouter } from 'next/navigation'
import { ArrowLeft, ArrowRight, Bug, ExternalLink, LoaderCircle, Search, Star } from 'lucide-react'
import { Lifecycle } from '@/components/Lifecycle'
import { Translation } from '@/components/Translation'
import { TelegramPost } from '@/components/TelegramPosts'
import { TagFilter, TagEditor, TagList } from '@/components/Tags'
import { Timeline } from '@/components/Timeline'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { formatDate } from '@/components/StatusBadge'
import { api, errorMessage, request } from '@/lib/api'
import type { VersionRange, Vulnerability, VulnerabilityDetail } from '@/types'

type Entry = Vulnerability & { favorite: boolean; changed: boolean; version: number }
interface Feed { items: Entry[]; total: number; limit: number; offset: number }

function formatVersionRange(range: VersionRange) {
  const parts: string[] = []
  if (range.all_versions) parts.push('все версии')
  if (range.exact_versions.length) parts.push(`точно: ${range.exact_versions.join(', ')}`)
  if (range.introduced) parts.push(`с ${range.introduced}`)
  if (range.start_including) parts.push(`≥ ${range.start_including}`)
  if (range.start_excluding) parts.push(`> ${range.start_excluding}`)
  if (range.fixed) parts.push(`исправлено в ${range.fixed}`)
  if (range.last_affected) parts.push(`последняя уязвимая ${range.last_affected}`)
  if (range.end_including) parts.push(`≤ ${range.end_including}`)
  if (range.end_excluding) parts.push(`< ${range.end_excluding}`)
  if (range.excluded_versions.length) parts.push(`кроме ${range.excluded_versions.join(', ')}`)
  return `${range.status === 'UNAFFECTED' ? 'Не затронуто' : 'Затронуто'} · ${range.version_scheme} · ${parts.join(' · ')}`
}

function severity(score: number | null) {
  if (score === null) return { label: 'Нет CVSS', style: 'bg-secondary text-muted-foreground' }
  if (score >= 9) return { label: score.toFixed(1), style: 'bg-destructive/15 text-[#f3a49e]' }
  if (score >= 7) return { label: score.toFixed(1), style: 'bg-[#dfc77c]/10 text-[#dfc77c]' }
  return { label: score.toFixed(1), style: 'bg-primary/10 text-primary' }
}

const noTags: string[] = []

export default function VulnerabilitiesPage({ initialQuery = '', view = 'all', tags = noTags }: { initialQuery?: string; view?: FeedView; tags?: string[] }) {
  const [feed, setFeed] = useState<Feed>({ items: [], total: 0, limit: 50, offset: 0 })
  const [query, setQuery] = useState(initialQuery)
  const search = initialQuery
  const filter = { view, search, tags }
  const router = useRouter()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [detail, setDetail] = useState<VulnerabilityDetail | null>(null)
  const [saving, setSaving] = useState(false)
  const [tab, setTab] = useState('card')
  const [detailLoading, setDetailLoading] = useState(false)

  const load = useCallback(async (offset = 0) => {
    setLoading(true); setError('')
    try {
      const params = new URLSearchParams({ view, limit: '50', offset: String(offset) })
      for (const tag of tags) params.append('tag', tag)
      if (search) params.set('q', search)
      setFeed(await api.get<Feed>(`/vulnerabilities?${params}`))
    } catch (err) { setError(errorMessage(err)) }
    finally { setLoading(false) }
  }, [search, view, tags])
  useEffect(() => { void load() }, [load])

  function submit(event: FormEvent) {
    event.preventDefault()
    const value = query.trim()
    if (value === search) { void load(0); return }
    router.push(feedUrl(view, value, tags))
  }

  async function favorite(item: Entry, save: boolean) {
    setSaving(true)
    try {
      const path = '/vulnerabilities/' + item.id + '/favorite'
      if (save) await request(path + '?version=' + item.version, { method: 'PUT' })
      else await request(path, { method: 'DELETE' })
      const leaves = (view === 'favorites' && !save) || view === 'changed'
      const previous = leaves && feed.items.length === 1
      await load(previous ? Math.max(0, feed.offset - feed.limit) : feed.offset)
      toast.success(!save ? 'Убрано из избранного' : item.favorite ? 'Версия отмечена как проверенная' : 'Добавлено в избранное')
    } catch (err) {
      toast.error(errorMessage(err))
      await load(feed.offset)
    } finally { setSaving(false) }
  }

  async function openDetail(item: Vulnerability, initialTab = "card") {
    setTab(initialTab)
    setDetailLoading(true)
    try { setDetail(await api.get<VulnerabilityDetail>(`/vulnerabilities/${item.id}`)) }
    catch (err) { setError(errorMessage(err)) }
    finally { setDetailLoading(false) }
  }

  return <div className="space-y-5">
    <nav aria-label="Фильтры ленты" className="flex flex-wrap gap-1 rounded-lg border bg-card p-1 sm:w-fit">
      {(Object.keys(views) as FeedView[]).map(mode =>
        <Link key={mode} aria-current={view === mode ? 'page' : undefined}
          className="flex items-center gap-1.5 rounded-md px-3 py-2 text-xs text-muted-foreground hover:text-foreground aria-[current=page]:bg-accent aria-[current=page]:text-primary"
          href={feedUrl(mode, search, tags)}>{mode === 'favorites' && <Star size={14} />}{views[mode]}</Link>)}
      <Link className="rounded-md px-3 py-2 text-xs text-primary hover:bg-accent"
        href={feedUrl('all','',tags).replace('/vulnerabilities','/statistics')}>{tags.length?'Статистика по тегам':'Статистика'}</Link>
    </nav>
    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"><form onSubmit={submit} className="flex flex-1 gap-2 sm:max-w-xl"><div className="relative flex-1"><Search className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" /><Input maxLength={200} aria-label="Поиск уязвимостей" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="CVE ID или текст описания" className="h-10 bg-card pl-9 text-xs" /></div><Button type="submit" variant="outline">Найти</Button></form><div className="text-xs text-muted-foreground">Всего записей · <span className="mono text-foreground">{feed.total}</span></div></div>
    <TagFilter {...filter} key={detail ? "editing" : "feed"} />
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}<Button size="sm" variant="outline" className="ml-4" onClick={() => load(feed.offset)}>Повторить</Button></div>}
    <section className="panel overflow-hidden">
      <div className="flex items-center justify-between border-b border-border px-5 py-4"><div><h2 className="text-sm font-semibold">Лента уязвимостей</h2><p className="mt-1 text-xs text-muted-foreground">Откройте запись, чтобы увидеть версии и ссылки на источники</p></div><Bug className="h-4 w-4 text-muted-foreground" /></div>
      {loading && feed.items.length === 0 ? <div className="space-y-3 p-5">{[1, 2, 3, 4, 5].map((item) => <Skeleton key={item} className="h-16" />)}</div> : feed.items.length === 0 ? <div className="px-5 py-16 text-center"><Bug className="mx-auto mb-4 h-10 w-10 text-muted-foreground" strokeWidth={1.3} /><h3 className="text-sm font-semibold">{search || tags.length ? 'Уязвимости не найдены' : view === 'favorites' ? 'В избранном пока пусто' : view === 'changed' ? 'Новых изменений нет' : 'Данные ещё не собраны'}</h3><p className="mx-auto mt-2 max-w-md text-xs leading-5 text-muted-foreground">{tags.length ? 'Снимите один или несколько тегов.' : search ? 'Измените поисковый запрос.' : view !== 'all' ? 'Поставьте звезду рядом с записью в общей ленте. Здесь можно отслеживать обновления.' : 'Подключите источник и запустите сбор. Здесь появятся реальные CVE без дубликатов.'}</p>{search && <Button variant="outline" size="sm" className="mt-5" onClick={() => { setQuery(''); router.push(feedUrl(view, '', tags)) }}>Сбросить поиск</Button>}</div> : <div className="overflow-x-auto"><table className="w-full min-w-[1000px] text-left text-xs"><thead className="border-b border-border bg-secondary/20 text-muted-foreground"><tr><th className="px-5 py-3 font-medium">CVE / GHSA / описание</th><th className="px-5 py-3 font-medium">CVSS</th><th className="px-5 py-3 font-medium">Источники</th><th className="px-5 py-3 font-medium">Опубликовано</th><th className="px-5 py-3 font-medium">Обнаружено</th><th className="px-5 py-3 text-right font-medium">Карточка</th></tr></thead><tbody className="divide-y divide-border">{feed.items.map((item) => { const score = severity(item.cvss_score); return <tr key={item.id} className="hover:bg-secondary/30"><td className="max-w-xl px-5 py-4"><div className="flex items-center gap-2">
        <button type="button" aria-pressed={item.favorite} disabled={saving || loading}
          aria-label={`${item.favorite ? 'Убрать из избранного' : 'Добавить в избранное'} ${item.cve_id || item.advisory_id}`}
          title={item.favorite ? 'Убрать из избранного' : 'Добавить в избранное'}
          onClick={() => favorite(item, !item.favorite)} className="table-button shrink-0">
          <Star size={17} className={item.favorite ? 'fill-current text-amber-300' : ''} />
        </button><button type="button" onClick={() => openDetail(item)} className="mono text-left text-sm font-semibold text-primary hover:underline">{item.cve_id || item.advisory_id}</button>
        {item.changed && <button className="rounded bg-amber-400/10 px-2 py-1 text-amber-300 hover:underline" onClick={() => openDetail(item, 'history')}>Что изменилось?</button>}</div>
        {item.changed && <button type="button" disabled={saving || loading} onClick={() => favorite(item, true)} className="my-1 text-xs text-primary hover:underline">Отметить проверенным</button>}<p className="mt-1 line-clamp-2 text-[11px] leading-5 text-muted-foreground">{item.canonical_summary || item.title}</p>
        {!!item.possible_duplicates?.length && <details className="my-2 text-xs">
          <summary className="cursor-pointer text-amber-300">Возможный дубль · общая ссылка</summary>
          <div className="mt-2 flex flex-wrap gap-2">{item.possible_duplicates.map(id=><Link key={id} href={feedUrl('all',id)} className="text-primary hover:underline">{id}</Link>)}</div>
        </details>}
        <TagList {...filter} items={item.tags ?? []} more={() => openDetail(item)} />
        </td><td className="px-5 py-4"><span className={`mono inline-flex min-w-12 justify-center rounded px-2 py-1 font-medium ${score.style}`} title={item.cvss_vector || undefined}>{score.label}</span>{item.cvss_version && <div className="mt-1 text-[10px] text-muted-foreground">v{item.cvss_version}</div>}</td><td className="px-5 py-4"><div className="flex flex-wrap gap-1">{item.sources.map((source) => <span key={source} className="rounded bg-secondary px-1.5 py-1 text-[9px] text-muted-foreground">{source}</span>)}</div></td><td className="whitespace-nowrap px-5 py-4 text-muted-foreground">{formatDate(item.published_at)}</td><td className="whitespace-nowrap px-5 py-4 text-muted-foreground">{formatDate(item.first_seen_at)}</td><td className="px-5 py-4 text-right"><Button size="sm" variant="ghost" onClick={() => openDetail(item)}>Открыть<ArrowRight className="ml-1 h-3.5 w-3.5" /></Button></td></tr>})}</tbody></table></div>}
      {feed.total > feed.limit && <div className="flex items-center justify-between border-t border-border p-4"><Button size="sm" variant="outline" disabled={feed.offset === 0 || loading} onClick={() => load(Math.max(0, feed.offset - feed.limit))}><ArrowLeft className="mr-2 h-4 w-4" />Назад</Button><span className="text-xs text-muted-foreground">{feed.offset + 1}–{Math.min(feed.offset + feed.limit, feed.total)} из {feed.total}</span><Button size="sm" variant="outline" disabled={feed.offset + feed.limit >= feed.total || loading} onClick={() => load(feed.offset + feed.limit)}>Далее<ArrowRight className="ml-2 h-4 w-4" /></Button></div>}
    </section>
    {detailLoading && <div className="fixed bottom-5 right-5 rounded-md border border-border bg-card p-3 shadow-lg"><LoaderCircle className="h-5 w-5 animate-spin text-primary" /></div>}
    <Dialog open={Boolean(detail)} onOpenChange={(open) => !open && setDetail(null)}><DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-3xl">{detail && <><DialogHeader><DialogTitle className="mono text-primary">{detail.cve_id || detail.advisory_id}</DialogTitle><DialogDescription>{detail.title}</DialogDescription></DialogHeader>
      <Tabs value={tab} onValueChange={setTab} className="min-w-0">
        <TabsList aria-label="Разделы карточки">
          <TabsTrigger value="card">Карточка</TabsTrigger>
          <TabsTrigger value="life">События</TabsTrigger>
          <TabsTrigger value="history">История · {detail.snapshots_count}</TabsTrigger>
        </TabsList>
        <TabsContent value="life"><Lifecycle key={detail.id} id={detail.id} /></TabsContent>
        <TabsContent value="history"><Timeline key={detail.id} id={detail.id} /></TabsContent>
        <TabsContent value="card"><div className="space-y-5">
          <TagEditor {...filter} key={detail.id} id={detail.id} items={detail.tags ?? []} update={next => {
            setDetail(current => current?.id === detail.id ? { ...current, tags: next } : current)
            void load(feed.offset)
          }} />
          <p className="whitespace-pre-wrap text-sm leading-6 text-muted-foreground">{detail.canonical_summary || 'Описание не предоставлено источником.'}</p>
          {detail.canonical_summary && /[A-Za-z]{3,}/.test(detail.canonical_summary) && <Translation key={detail.id} text={detail.canonical_summary} />}
          {detail.categories.length > 0 && <div><div className="field-label">Категории</div><div className="flex flex-wrap gap-2">{detail.categories.map((category) => <span key={category} className="mono rounded-md border border-primary/30 bg-primary/10 px-2 py-1 text-[10px] text-primary">{category}</span>)}</div></div>}<div className="grid grid-cols-2 gap-3 sm:grid-cols-4">{[['CVSS', detail.cvss_score?.toFixed(1) || '—'], ['Статус', detail.cve_status || detail.record_type], ['Снимки', detail.snapshots_count], ['Источников', detail.sources.length]].map(([label, value]) => <div key={label} className="rounded-md border border-border bg-card p-3"><div className="text-[10px] text-muted-foreground">{label}</div><div className="mono mt-1 text-sm font-semibold">{value}</div></div>)}</div>{detail.cvss_vector && <div><div className="field-label">CVSS vector</div><code className="block break-all rounded-md bg-card p-3 text-xs">{detail.cvss_vector}</code></div>}<div><h3 className="mb-3 text-sm font-semibold">Затронутые продукты</h3>{detail.affected_products.length === 0 ? <p className="text-xs text-muted-foreground">Структурированные продукты не предоставлены этим источником.</p> : <div className="max-h-64 space-y-2 overflow-y-auto">{detail.affected_products.map((product, index) => <div key={`${product.cpe23}-${index}`} className="rounded-md border border-border p-3 text-xs"><div className="font-medium">{[product.vendor, product.product].filter(Boolean).join(' · ') || (product.cpe23 ? 'CPE configuration' : 'Продукт не указан источником')}</div>{product.cpe23 && <code className="mt-1 block break-all text-[10px] text-muted-foreground">{product.cpe23}</code>}{typeof product.conditions.vulnerable_version_range === 'string' && <code className="mt-1 block break-all text-[10px] text-muted-foreground">Исходный диапазон: {product.conditions.vulnerable_version_range}</code>}{product.version_ranges.map((range) => <code key={range.id} className="mt-1 block break-all rounded bg-secondary/50 p-1.5 text-[10px] text-muted-foreground">{formatVersionRange(range)}</code>)}{product.patch_status === 'PATCH_AVAILABLE' && <div className="mt-1 text-[10px] text-primary">Patch: {String(product.conditions.first_patched_version || 'доступен')}</div>}</div>)}</div>}</div><div className="flex flex-wrap gap-4">{detail.cve_id && <><a href={`https://www.cve.org/CVERecord?id=${detail.cve_id}`} target="_blank" rel="noreferrer" className="inline-flex items-center text-xs text-primary hover:underline">Открыть CVE.org<ExternalLink className="ml-1 h-3.5 w-3.5" /></a><a href={`https://nvd.nist.gov/vuln/detail/${detail.cve_id}`} target="_blank" rel="noreferrer" className="inline-flex items-center text-xs text-primary hover:underline">Открыть NVD<ExternalLink className="ml-1 h-3.5 w-3.5" /></a></>}{detail.advisory_id?.startsWith('GHSA-') && <a href={`https://github.com/advisories/${detail.advisory_id}`} target="_blank" rel="noreferrer" className="inline-flex items-center text-xs text-primary hover:underline">Открыть GitHub Advisory<ExternalLink className="ml-1 h-3.5 w-3.5" /></a>}{detail.advisory_id?.startsWith('RHSA-') && <a href={`https://access.redhat.com/errata/${detail.advisory_id}`} target="_blank" rel="noreferrer" className="inline-flex items-center text-xs text-primary hover:underline">Открыть Red Hat Advisory<ExternalLink className="ml-1 h-3.5 w-3.5" /></a>}</div>
          <TelegramPost key={detail.id} id={detail.id} version={detail.version} />
          </div></TabsContent></Tabs></>}</DialogContent></Dialog>
  </div>
}
