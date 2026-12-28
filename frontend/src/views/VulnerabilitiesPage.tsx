'use client'

import { bulletinText } from '@/lib/bulletin'
import { RiskScore } from '@/components/Risk'
import { SourceLinks } from '@/components/SourceLinks'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import Link from 'next/link'
import { toast } from 'sonner'
import { parseSearch, searchTerm, feedUrl, views, type FeedView } from '@/lib/feed'
import { useRouter } from 'next/navigation'
import { ArrowLeft, ArrowRight, Bug, ExternalLink, LoaderCircle, Search, Star } from 'lucide-react'
import { Columns } from '@/components/DisplaySettings'
import { NewRecords } from '@/components/NewRecords'
import { titles } from '@/lib/workspace'
import { useWorkspace, stored } from '@/components/Workspace'
import { BulkBar, copyIds } from '@/components/BulkBar'
import { readFeed, type Reading } from '@/lib/feedState'
import { Lifecycle } from '@/components/Lifecycle'
import { Translation } from '@/components/Translation'
import { useAuth } from '@/hooks/useAuth'
import { TelegramPost } from '@/components/TelegramPosts'
import { TagFilter, TagEditor, TagList } from '@/components/Tags'
import { Timeline } from '@/components/Timeline'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { formatDate } from '@/components/StatusBadge'
import { api, errorMessage, request } from '@/lib/api'
import type { VersionRange, Vulnerability, VulnerabilityDetail } from '@/types'

type Entry = Vulnerability & { favorite: boolean; changed: boolean; version: number }
interface Feed { position?: number|null; new_count?:number; as_of?:string; items: Entry[]; total: number; limit: number; offset: number }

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

const noTags: string[] = []

export default function VulnerabilitiesPage({ initialQuery = '', view = 'all', tags = noTags }: { initialQuery?: string; view?: FeedView; tags?: string[] }) {
  const {user}=useAuth()
  const [feed, setFeed] = useState<Feed>({ items: [], total: 0, limit: 50, offset: 0 })
  const [searchMode, setSearchMode] = useState(parseSearch(initialQuery).mode)
  const [query, setQuery] = useState(parseSearch(initialQuery).value)
  const term = searchTerm(searchMode, query)
  const search = initialQuery
  const filter = { view, search, tags }
  const router = useRouter()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [detail, setDetail] = useState<VulnerabilityDetail | null>(null)
  const [saving, setSaving] = useState(false)
  const section=useRef('card')
  function jumpTo(key:string){
    section.current=key
    document.getElementById('bulletin-'+key)?.scrollIntoView({block:'start'})
  }
  const [detailLoading, setDetailLoading] = useState(false)

  const {prefs,storage}=useWorkspace()
  const [previous]=useState<Reading>(()=>prefs.resume?readFeed(stored(storage+'feed')):{})
  const [active,setActive]=useState(previous.id)
  const [selected,setSelected]=useState<string[]>([])
  const layout=prefs.layout
  const columns=layout.columns.filter(k=>!layout.off.includes(k))
  const snapshot=useRef<string|undefined>(undefined)
  const requestId=useRef(0)
  const detailId=useRef(0)
  const searchBox=useRef<HTMLInputElement>(null)
  const [desktop,setDesktop]=useState(false)
  useEffect(()=>{
    const mq=window.matchMedia('(min-width: 1100px)')
    const sync=()=>setDesktop(mq.matches)
    sync()
    mq.addEventListener('change',sync)
    return ()=>mq.removeEventListener('change',sync)
  },[])
  const remember=useCallback((value:Reading)=>{
    if(document.documentElement.dataset.touring||!prefs.resume||!storage)return
    try {
      const before=readFeed(stored(storage+'feed'))
      localStorage.setItem(storage+'feed',JSON.stringify({...before,...value}))
    } catch { /* Storage unavailable. */ }
  },[storage,prefs.resume])
  const load = useCallback(async (offset = 0, seek=false, fresh=false) => {
    const seq=++requestId.current
    setLoading(true); setError('')
    try {
      const params = new URLSearchParams({ view, limit: String(prefs.size), offset: String(offset) })
      for (const tag of tags) params.append('tag', tag)
      if (search) params.set('q', search)
      if(previous.id)params.set('anchor',previous.id)
      if(previous.asOf)params.set('since',previous.asOf)
      if(!fresh&&snapshot.current)params.set('snapshot',snapshot.current)
      if(seek)params.set('seek','true')
      const data=await api.get<Feed>(`/vulnerabilities?${params}`)
      if(seq!==requestId.current)return
      snapshot.current=data.as_of
      setFeed(data)
      setSelected([])
      if(data.offset===0 && data.as_of && view==='all' && !search && !tags.length)remember({asOf:data.as_of})
      if(seek && previous.id && data.position!=null){
        setActive(previous.id)
        requestAnimationFrame(()=>document.getElementById('entry-'+previous.id)?.scrollIntoView({block:'center'}))
      }
    } catch (err) { if(seq===requestId.current)setError(errorMessage(err)) }
    finally { if(seq===requestId.current)setLoading(false) }
  }, [search, view, tags, previous, prefs.size,remember])
  useEffect(() => {
    void load()
    window.scrollTo(0,0)
    const requests=requestId, details=detailId
    return ()=>{requests.current++;details.current++}
  }, [load])
  function submit(event: FormEvent) {
    event.preventDefault()
    const value = term
    if (term.length > 200) return
    if (value === search) { void load(0,false,true); return }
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

  function mark(item:Vulnerability,section='card'){
    setActive(item.id)
    remember({id:item.id,label:item.cve_id||item.advisory_id||item.title,tab:section})
  }

  async function openDetail(item:Pick<Vulnerability,'id'>, initialTab = 'card') {
    const seq=++detailId.current
    setDetailLoading(true)
    try {
      const next=await api.get<VulnerabilityDetail>(`/vulnerabilities/${item.id}`)
      if(seq!==detailId.current)return
      section.current=initialTab
      setDetail(next)
      mark(next,initialTab)
      requestAnimationFrame(()=>{
        document.getElementById('entry-'+item.id)?.scrollIntoView({block:'nearest'})
        if(initialTab!=='card')jumpTo(initialTab)
      })
    } catch (err) { if(seq===detailId.current)toast.error(errorMessage(err)) }
    finally { if(seq===detailId.current)setDetailLoading(false) }
  }

  function toggle(id:string){
    setSelected(ids=>ids.includes(id)?ids.filter(k=>k!==id):[...ids,id])
  }
  const current=feed.items.findIndex(i=>i.id===active)
  function move(step:number){
    const item=feed.items[current<0?0:current+step]
    if (!item)return
    if(detail)void openDetail(item,section.current)
    else {
      mark(item)
      document.getElementById('entry-'+item.id)?.scrollIntoView({block:'nearest'})
    }
  }
  function newest(){
    window.scrollTo(0,0)
    void load(0,false,true)
  }
  useEffect(()=>{
    function press(event:KeyboardEvent){
      if(!prefs.keys||event.defaultPrevented||event.repeat||event.isComposing||event.altKey||event.ctrlKey||event.metaKey||event.shiftKey||saving||loading||detailLoading)return
      if((event.target as HTMLElement)?.closest?.('input,textarea,select,[contenteditable=true],[role=combobox]'))return
      if(document.querySelector('[role=alertdialog], [role=dialog]:not([data-feed-card])'))return
      const action=Object.entries(prefs.bindings).find(([,code])=>code===event.code)?.[0]
      if(!action||detail&&!['next','previous','copy'].includes(action))return
      event.preventDefault()
      const item=feed.items[current]
      if(action==='search'){searchBox.current?.focus();searchBox.current?.select()}
      if(action==='next'||action==='previous')move(action==='next'?1:-1)
      if(action==='open' && feed.items.length)void openDetail(item||feed.items[0])
      if(action==='check' && item)toggle(item.id)
      if(action==='copy' && (detail||item))void copyIds([detail||item])
      if(action==='refresh'&&!selected.length)void load(0,false,true)
      if(action==='top'&&!selected.length)newest()
    }
    window.addEventListener('keydown',press)
    return ()=>window.removeEventListener('keydown',press)
  })

  const copy=bulletinText(detail??{})
  const canPost=user?.permissions.includes('telegram:write')
  return <div className="space-y-5">
    <nav data-tour="views" aria-label="Фильтры ленты" className="flex flex-wrap gap-1 rounded-lg border bg-card p-1 sm:w-fit">
      {(Object.keys(views) as FeedView[]).map(mode =>
        <Link key={mode} aria-current={view === mode ? 'page' : undefined}
          className="flex items-center gap-1.5 rounded-md px-3 py-2 text-xs text-muted-foreground hover:text-foreground aria-[current=page]:bg-accent aria-[current=page]:text-primary"
          href={feedUrl(mode, search, tags)}>{mode === 'favorites' && <Star size={14} />}{views[mode]}</Link>)}
      <Link className="rounded-md px-3 py-2 text-xs text-primary hover:bg-accent"
        href={feedUrl('all','',tags).replace('/vulnerabilities','/statistics')}>{tags.length?'Статистика по тегам':'Статистика'}</Link>
    </nav>
    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"><form onSubmit={submit} className="flex flex-1 flex-wrap gap-2 sm:max-w-xl">
      <select aria-label="Режим поиска" value={searchMode} onChange={e => setSearchMode(e.target.value)} className="h-10 rounded-md border bg-card px-2 text-xs">
        <option value="">Фрагмент</option><option value="words:">Все слова</option><option value="=">Точный ID</option>
      </select>
      <div className="relative min-w-40 flex-1"><Search className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" /><Input ref={searchBox} maxLength={200} aria-label="Поиск уязвимостей" value={query} onChange={(event) => setQuery(event.target.value)} placeholder={searchMode === '=' ? 'CVE-2024-3094' : searchMode ? 'Слова в любом порядке' : 'CVE ID или текст описания'} className="h-10 bg-card pl-9 text-xs" /></div><Button type="submit" variant="outline" disabled={term.length > 200}>Найти</Button>
      {term.length > 200 && <small role="alert" className="basis-full">Сократите запрос на {term.length - 200} симв.</small>}</form><div className="text-xs text-muted-foreground">Всего записей · <span className="mono text-foreground">{feed.total}</span></div></div>
    <div className="flex flex-wrap items-start justify-between gap-2">
      <TagFilter {...filter} key={detail ? "editing" : "feed"} />
      <Columns />
    </div>
    {prefs.notify&&feed.as_of&&<NewRecords key={feed.as_of} since={feed.as_of} view={view} query={search} tags={tags}
      blocked={!!detail||detailLoading||!!selected.length||saving||loading} show={newest} />}
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}<Button size="sm" variant="outline" className="ml-4" onClick={() => load(feed.offset)}>Повторить</Button></div>}
    <div className="flex flex-wrap items-center gap-3 text-xs">
      {!!feed.new_count&&<span className="rounded-md bg-primary/10 px-3 py-2 font-semibold text-primary">Новых с прошлого визита · {feed.new_count}</span>}
      {previous.id&&feed.position!=null&&<>
        <button className="text-primary hover:underline" disabled={loading||saving||!!selected.length} onClick={()=>load(0,true)}>
          К прошлому выбору · {previous.label} · № {feed.position+1}
        </button>
        <button className="text-muted-foreground hover:underline" onClick={()=>openDetail({id:previous.id!},previous.tab)}>Продолжить чтение</button>
      </>}
      <button onClick={newest} disabled={loading||saving||!!selected.length} className="ml-auto rounded-md border px-3 py-2 hover:bg-accent disabled:opacity-40">{feed.offset?'К новым записям':'Обновить ленту'}</button>
    </div>
    {!!selected.length&&<BulkBar key={selected.join(',')} items={feed.items.filter(i=>selected.includes(i.id))} busy={saving||loading} lock={setSaving} clear={()=>setSelected([])} reload={()=>load(feed.offset)} />}
    <section className={'feed-list panel overflow-hidden '+(prefs.compact?'feed-compact':'')}>
      <div className="flex items-center justify-between border-b border-border px-5 py-4"><div><h2 data-tour="feed" className="text-sm font-semibold">Лента уязвимостей</h2><p className="mt-1 text-xs text-muted-foreground">Откройте запись, чтобы увидеть версии и ссылки на источники</p></div><Bug className="h-4 w-4 text-muted-foreground" /></div>
      {loading && feed.items.length === 0 ? <div className="space-y-3 p-5">{[1, 2, 3, 4, 5].map((item) => <Skeleton key={item} className="h-16" />)}</div> : feed.items.length === 0 ? <div className="px-5 py-16 text-center"><Bug className="mx-auto mb-4 h-10 w-10 text-muted-foreground" strokeWidth={1.3} /><h3 className="text-sm font-semibold">{search || tags.length ? 'Уязвимости не найдены' : view === 'favorites' ? 'В избранном пока пусто' : view === 'changed' ? 'Новых изменений нет' : 'Данные ещё не собраны'}</h3><p className="mx-auto mt-2 max-w-md text-xs leading-5 text-muted-foreground">{tags.length ? 'Снимите один или несколько тегов.' : search ? 'Измените поисковый запрос.' : view !== 'all' ? 'Поставьте звезду рядом с записью в общей ленте. Здесь можно отслеживать обновления.' : 'Подключите источник и запустите сбор. Здесь появятся реальные CVE без дубликатов.'}</p>{search && <Button variant="outline" size="sm" className="mt-5" onClick={() => { setQuery(''); router.push(feedUrl(view, '', tags)) }}>Сбросить поиск</Button>}</div> : <div className="overflow-x-auto"><table className="table-fixed text-left text-xs" style={{minWidth:'100%',width:columns.reduce((n,k)=>n+layout.widths[k],56)}}>
        <colgroup><col style={{width:56}}/>{columns.map(k=><col key={k} style={{width:layout.widths[k]}}/>)}</colgroup><thead className="border-b border-border bg-secondary/20 text-muted-foreground"><tr><th><label className="select-hit"><input type="checkbox" aria-label="Выбрать страницу" disabled={loading||saving}
        checked={selected.length===feed.items.length} ref={node=>{if(node)node.indeterminate=selected.length>0&&selected.length<feed.items.length}}
        onChange={e=>setSelected(e.target.checked?feed.items.map(i=>i.id):[])} /><span>Выбрать страницу</span></label></th>{columns.map(k=><th key={k} className="px-3 py-3 font-medium">{titles[k]}</th>)}</tr></thead><tbody className="divide-y divide-border">{feed.items.map((item) => { const cells={entry:<><div className="flex flex-wrap items-center gap-2">
        <button type="button" aria-pressed={item.favorite} disabled={saving || loading || !!selected.length}
          aria-label={`${item.favorite ? 'Убрать из избранного' : 'Добавить в избранное'} ${item.cve_id || item.advisory_id}`}
          title={item.favorite ? 'Убрать из избранного' : 'Добавить в избранное'}
          onClick={() => favorite(item, !item.favorite)} className="table-button shrink-0">
          <Star size={17} className={item.favorite ? 'fill-current text-amber-300' : ''} />
        </button><button type="button" onClick={() => openDetail(item)} className="mono text-left text-sm font-semibold text-primary hover:underline">{item.cve_id || item.advisory_id}</button>
        {previous.id===item.id&&<span className="rounded bg-primary/10 px-2 py-1 text-xs text-primary">Здесь остановились</span>}
        {previous.asOf&&Date.parse(item.first_seen_at)>Date.parse(previous.asOf)&&<span className="text-xs text-primary">Новая</span>}
        {item.changed && <button className="rounded bg-amber-400/10 px-2 py-1 text-amber-300 hover:underline" onClick={() => openDetail(item, 'history')}>Что изменилось?</button>}</div>
        {item.changed && <button type="button" disabled={saving || loading || !!selected.length} onClick={() => favorite(item, true)} className="my-1 text-xs text-primary hover:underline">Отметить проверенным</button>}{prefs.summaries&&<p className="mt-1 line-clamp-2 text-[11px] leading-5 text-muted-foreground">{bulletinText(item).body}</p>}
        {!!item.possible_duplicates?.length && <details className="my-2 text-xs">
          <summary className="cursor-pointer text-amber-300">Возможный дубль · общая ссылка</summary>
          <div className="mt-2 flex flex-wrap gap-2">{item.possible_duplicates.map(id=><Link key={id} href={feedUrl('all',id)} className="text-primary hover:underline">{id}</Link>)}</div>
        </details>}
        <TagList {...filter} items={item.tags ?? []} more={() => openDetail(item)} />
        </>,
cvss:<><RiskScore score={item.cvss_score} vector={item.cvss_vector} />{item.cvss_version && <div className="mt-1 text-[10px] text-muted-foreground">v{item.cvss_version}</div>}</>,
sources:<SourceLinks compact links={item.source_links} kinds={item.sources} />,
published:<>{formatDate(item.published_at)}</>,
seen:<>{formatDate(item.first_seen_at)}</>,
open:<><Button size="sm" variant="ghost" onClick={() => openDetail(item)}>Открыть<ArrowRight className="ml-1 h-3.5 w-3.5" /></Button></>}; return <tr id={'entry-'+item.id} key={item.id} aria-current={item.id===active?'true':undefined}
        className={active===item.id?'marked-entry':selected.includes(item.id)?'bg-secondary':'hover:bg-secondary/30'}>
        <td><label className="select-hit"><input type="checkbox" aria-label={'Выбрать '+(item.cve_id||item.advisory_id)}
          checked={selected.includes(item.id)} disabled={loading||saving} onChange={()=>toggle(item.id)} /></label></td>{columns.map(k=><td data-col={k} data-label={titles[k]} key={k} className="px-3 py-4 [overflow-wrap:anywhere]">{cells[k]}</td>)}</tr>})}</tbody></table></div>}
      {feed.total > feed.limit && <div className="flex flex-wrap gap-2 items-center justify-between border-t border-border p-4"><Button size="sm" variant="outline" disabled={feed.offset === 0 || loading || saving || !!selected.length} onClick={() => load(Math.max(0, feed.offset - feed.limit))}><ArrowLeft className="mr-2 h-4 w-4" />Назад</Button><span className="text-xs text-muted-foreground">{feed.offset + 1}–{Math.min(feed.offset + feed.limit, feed.total)} из {feed.total}</span><Button size="sm" variant="outline" disabled={feed.offset + feed.limit >= feed.total || loading || saving || !!selected.length} onClick={() => load(feed.offset + feed.limit)}>Далее<ArrowRight className="ml-2 h-4 w-4" /></Button></div>}
    </section>
    {detailLoading && <div className="fixed bottom-5 right-5 rounded-md border border-border bg-card p-3 shadow-lg"><LoaderCircle className="h-5 w-5 animate-spin text-primary" /></div>}
    <Dialog modal={!prefs.panel||!desktop} open={Boolean(detail)} onOpenChange={open=>{
      if(!open){detailId.current++;setDetail(null);setDetailLoading(false)}
    }}>
      <DialogContent data-feed-card="" key={detail?.id} className={'max-h-[90dvh] overflow-y-auto sm:max-w-3xl '+(prefs.panel?'feed-panel':'')}
        onInteractOutside={event=>{if(prefs.panel&&desktop&&(event.target as HTMLElement).closest('table'))event.preventDefault()}}>
        {detail && <>
        <DialogHeader className="pr-8 text-left">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <DialogTitle className="mono text-primary">{detail.cve_id || detail.advisory_id}</DialogTitle>
            <span className="flex items-center gap-2 text-xs text-muted-foreground">
              CVSS {detail.cvss_version} <RiskScore score={detail.cvss_score} vector={detail.cvss_vector}/>
            </span>
          </div>
          <DialogDescription className={copy.heading?'text-sm leading-6':'sr-only'}>
            {copy.heading || 'Сведения об уязвимости и история изменений'}
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" disabled={current<=0||detailLoading} onClick={()=>move(-1)}>← Предыдущая</Button>
          <Button size="sm" variant="outline" disabled={current<0||current>=feed.items.length-1||detailLoading} onClick={()=>move(1)}>Следующая →</Button>
          <Button size="sm" variant="ghost" className="ml-auto text-primary" onClick={()=>copyIds([detail])}>Копировать ID</Button>
        </div>
        <nav aria-label="Переход к разделу" className="bulletin-links">
          {['События','История',...(canPost?['К посту Telegram']:[])].map((label,i)=>{
            const key=['life','history','post'][i]
            return <button type="button" key={key} onClick={()=>{mark(detail,key);jumpTo(key)}}>{label}</button>
          })}
        </nav>
        <section id="bulletin-card" className="bulletin-part space-y-4">
          <h3>Карточка</h3>
          <div className="space-y-2">
            {/[A-Za-z]{3,}/.test(copy.body) ? <Translation text={copy.body}/> :
              <p className="whitespace-pre-wrap text-sm leading-6">{copy.body || 'Описание не предоставлено источником.'}</p>}
          </div>
          {(detail.cve_status||detail.published_at) && <div className="flex flex-wrap gap-x-5 gap-y-1 text-sm text-muted-foreground">
            {detail.cve_status && <span>Статус · {detail.cve_status}</span>}
            {detail.published_at && <span>Опубликовано · {formatDate(detail.published_at)}</span>}
          </div>}
          <TagEditor {...filter} id={detail.id} items={detail.tags ?? []} update={next => {
            setDetail(current => current?.id === detail.id ? { ...current, tags: next } : current)
            void load(feed.offset)
          }} />
          {detail.categories.length > 0 && <div><div className="field-label">Категории</div><div className="flex flex-wrap gap-2">{detail.categories.map((category) => <span key={category} className="mono rounded-md border border-primary/30 bg-primary/10 px-2 py-1 text-[10px] text-primary">{category}</span>)}</div></div>}{detail.cvss_vector && <div><div className="field-label">CVSS vector</div><code className="block break-all rounded-md bg-card p-3 text-xs">{detail.cvss_vector}</code></div>}<div><h3 className="mb-3 text-sm font-semibold">Затронутые продукты</h3>{detail.affected_products.length === 0 ? <p className="text-xs text-muted-foreground">Структурированные продукты не предоставлены этим источником.</p> : <div className="max-h-64 space-y-2 overflow-y-auto">{detail.affected_products.map((product, index) => <div key={`${product.cpe23}-${index}`} className="rounded-md border border-border p-3 text-xs"><div className="font-medium">{[product.vendor, product.product].filter(Boolean).join(' · ') || (product.cpe23 ? 'CPE configuration' : 'Продукт не указан источником')}</div>{product.cpe23 && <code className="mt-1 block break-all text-[10px] text-muted-foreground">{product.cpe23}</code>}{typeof product.conditions.vulnerable_version_range === 'string' && <code className="mt-1 block break-all text-[10px] text-muted-foreground">Исходный диапазон: {product.conditions.vulnerable_version_range}</code>}{product.version_ranges.map((range) => <code key={range.id} className="mt-1 block break-all rounded bg-secondary/50 p-1.5 text-[10px] text-muted-foreground">{formatVersionRange(range)}</code>)}{product.patch_status === 'PATCH_AVAILABLE' && <div className="mt-1 text-[10px] text-primary">Patch: {String(product.conditions.first_patched_version || 'доступен')}</div>}</div>)}</div>}</div><div className="flex flex-wrap gap-4">{detail.cve_id && <><a href={`https://www.cve.org/CVERecord?id=${detail.cve_id}`} target="_blank" rel="noreferrer" className="inline-flex items-center text-xs text-primary hover:underline">Открыть CVE.org<ExternalLink className="ml-1 h-3.5 w-3.5" /></a><a href={`https://nvd.nist.gov/vuln/detail/${detail.cve_id}`} target="_blank" rel="noreferrer" className="inline-flex items-center text-xs text-primary hover:underline">Открыть NVD<ExternalLink className="ml-1 h-3.5 w-3.5" /></a></>}{detail.advisory_id?.startsWith('GHSA-') && <a href={`https://github.com/advisories/${detail.advisory_id}`} target="_blank" rel="noreferrer" className="inline-flex items-center text-xs text-primary hover:underline">Открыть GitHub Advisory<ExternalLink className="ml-1 h-3.5 w-3.5" /></a>}{detail.advisory_id?.startsWith('RHSA-') && <a href={`https://access.redhat.com/errata/${detail.advisory_id}`} target="_blank" rel="noreferrer" className="inline-flex items-center text-xs text-primary hover:underline">Открыть Red Hat Advisory<ExternalLink className="ml-1 h-3.5 w-3.5" /></a>}</div>
          <section className="space-y-2"><h3 className="field-label">Первоисточники</h3><SourceLinks links={detail.source_links} kinds={detail.sources} /></section>
        </section>
        <section id="bulletin-life" className="bulletin-part">
          <h3>События</h3>
          <Lifecycle id={detail.id}/>
        </section>
        <section id="bulletin-history" className="bulletin-part">
          <h3>История <span className="text-sm text-muted-foreground">{detail.snapshots_count}</span></h3>
          <Timeline id={detail.id}/>
        </section>
        {canPost && <section id="bulletin-post" className="bulletin-part">
          <h3>Пост в Telegram</h3>
          <TelegramPost key={detail.id+":"+detail.version} id={detail.id} version={detail.version}/>
        </section>}
        </>}</DialogContent></Dialog>
  </div>
}
