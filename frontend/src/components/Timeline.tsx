'use client'

import { useEffect, useRef, useState } from 'react'
import { bulletinText } from '@/lib/bulletin'
import { History } from 'lucide-react'
import { api, errorMessage } from '@/lib/api'
import { formatDate } from '@/components/StatusBadge'
import { Button } from '@/components/ui/button'

const labels: Record<string, string> = {
  title: 'Заголовок', summary: 'Описание', score: 'Оценка CVSS', scale: 'Версия CVSS',
  vector: 'Вектор CVSS', status: 'Статус', products: 'Продукты',
  versions: 'Диапазоны версий', patches: 'Исправления',
}
type Change = { field: string; added: string[]; removed: string[]; truncated: boolean }
type Snapshot = {
  id: string; source: string; at: string; external_id: string; revision: number | null
  changes: Change[]; unseen: boolean; partial: boolean; first: boolean; legacy: boolean
}
type Page = { items: Snapshot[]; more: boolean; version: number; seen_version: number | null }

function Values({ values, old, first }: { values: string[]; old?: boolean; first: boolean }) {
  if (!values.length) return null
  const style = first ? 'bg-secondary' : old ? 'bg-red-400/10 text-red-200' : 'bg-emerald-400/10 text-emerald-200'
  return <div className={`min-w-0 space-y-1 rounded-md p-2.5 ${style}`}>
    {!first && <div className="font-semibold">{old ? '− Убрано' : '+ Добавлено'}</div>}
    {values.map((v, i) => <p key={i} className="whitespace-pre-wrap [overflow-wrap:anywhere]">{v}</p>)}
  </div>
}

function EventRow({ item }: { item: Snapshot }) {
  const [expanded, setExpanded] = useState(false)
  const summary=item.changes.find(change=>change.field==='summary')
  const changes=item.changes.filter(change=>{
    if(change.field!=='title'||!summary)return true
    return (['added','removed'] as const).some(side=>change[side].some((title,i)=>{
      const body=summary[side][i]
      if(!body)return true
      const fields=bulletinText({advisory_id:item.external_id,title,canonical_summary:body})
      return !!fields.heading || fields.body!==bulletinText({advisory_id:item.external_id,canonical_summary:body}).body
    }))
  })
  const compact = changes.filter(c => ['score', 'patches', 'versions', 'status'].includes(c.field))
  const score = changes.find(c => c.field === 'score')
  return <li className="relative border-l pl-5 pb-5 last:pb-0">
    <span className={`absolute -left-1.5 top-1.5 h-3 w-3 rounded-full border-2 border-background ${item.unseen ? 'bg-amber-300' : 'bg-primary'}`} />
    <div className="flex flex-wrap items-center gap-2">
      <span className="font-semibold">{item.source}</span>
      {item.unseen && <span className="rounded bg-amber-300/10 px-2 py-0.5 text-xs text-amber-200">После проверки</span>}
      <time dateTime={item.at} className="text-xs text-muted-foreground">{formatDate(item.at)}</time>
    </div>
    <div className="mt-1 break-all text-xs text-muted-foreground">{item.external_id}</div>
    <div className="mt-2 text-sm">{item.first ? 'Первая запись этого источника' :
      changes.length ? (compact.length ? compact : changes).map(c => labels[c.field]).join(' · ') :
      'Новый снимок без различий в доступных полях'}</div>
    {score && !item.first && <div className="mono mt-2 text-sm">
      CVSS <span className="text-red-200">{score.removed[0] ?? 'нет оценки'}</span> → <span className="text-emerald-200">{score.added[0] ?? 'нет оценки'}</span>
    </div>}
    {item.legacy && <p className="mt-1 text-xs text-muted-foreground">Архивный снимок. Данные извлечены из сохранённой записи.</p>}
    {item.partial && <p className="mt-1 text-xs text-amber-200">Часть данных недоступна. Сравнены только сохранившиеся поля.</p>}
    {changes.length > 0 && <button type="button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}
      className="mt-2 text-xs font-semibold text-primary hover:underline">
      {expanded ? 'Свернуть' : item.first ? 'Показать исходные данные' : 'Сравнить версии'} · {changes.length}
    </button>}
    {expanded && changes.map(change => <div key={change.field} className="mt-3 space-y-1.5 text-xs">
      <h4 className="font-medium">{labels[change.field]}</h4>
      <div className={`grid gap-2 ${change.added.length && change.removed.length ? 'sm:grid-cols-2' : ''}`}>
        <Values values={change.removed} old first={item.first} />
        <Values values={change.added} first={item.first} />
      </div>
      {change.truncated && <p className="text-muted-foreground">Показана часть данных. Проверьте полную запись у источника.</p>}
    </div>)}
  </li>
}

export function Timeline({ id }: { id: string }) {
  const [page, setPage] = useState<Page>()
  const version = useRef<number | undefined>(undefined)
  const [notice, setNotice] = useState('')
  const [offset, setOffset] = useState(0)
  const [retry, setRetry] = useState(0)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(true)
  useEffect(() => {
    let active = true
    async function load() {
      try {
        const data = await api.get<Page>(`/vulnerabilities/${id}/timeline?offset=${offset}&limit=10`)
        if (!active) return
        if (offset && data.version !== version.current) {
          setNotice('Появились новые данные. История обновлена с начала.')
          setPage(undefined)
          setOffset(0)
          return
        }
        version.current = data.version
        setPage(prev => offset && prev && prev.version === data.version
          ? { ...data, items: [...prev.items, ...data.items] } : data)
        setError('')
      } catch (e) { if (active) setError(errorMessage(e)) }
      finally { if (active) setBusy(false) }
    }
    void load()
    return () => { active = false }
  }, [id, offset, retry])
  return <section aria-label="История изменений" className="min-w-0 py-2">
    <p className="flex gap-2 text-xs leading-5 text-muted-foreground"><History className="shrink-0" size={16} />
      Время загрузки в MSTI. Сравниваются соседние снимки одной записи у одного источника.
    </p>
    {notice && <p role="status" className="my-3 text-xs text-primary">{notice}</p>}
    {page && <ol className="ml-2 mt-5">{page.items.map(item => <EventRow item={item} key={item.id} />)}</ol>}
    {page && !page.items.length && <p className="py-5 text-sm">История пока не собрана.</p>}
    {busy ? <p role="status" className="p-3 text-xs">Загрузка истории…</p> : error ?
      <div role="alert" className="mt-3 text-sm">{error} <Button size="sm" onClick={() => { setBusy(true); setRetry(n => n + 1) }}>Повторить</Button></div>
      : page?.more && <Button size="sm" variant="outline" className="mt-4" onClick={() => { setBusy(true); setOffset(page.items.length) }}>
        Более ранние события
      </Button>}
  </section>
}
