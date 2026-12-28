'use client'

import { Severity } from '@/components/Risk'
import { useRef, useCallback, useEffect, useState, type FormEvent } from 'react'
import { ClipboardCheck, Eye, RefreshCw, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { ModerationReviewDialog } from '@/components/ModerationReviewDialog'
import { formatDate, StatusBadge } from '@/components/StatusBadge'
import { useAuth } from '@/hooks/useAuth'
import { api, errorMessage } from '@/lib/api'
import type { ModerationItem, Page } from '@/types'

const reasonLabels: Record<string, string> = {
  APPROVAL_REQUIRED: 'Требуется подтверждение',
  MISSING_CVSS: 'Нет CVSS',
  INVALID_CVSS: 'Некорректный CVSS',
}

export default function ModerationPage() {
  const { user } = useAuth()
  const [items, setItems] = useState<ModerationItem[]>([])
  const [total, setTotal] = useState(0)
  const [status, setStatus] = useState('PENDING')
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<ModerationItem | null>(null)
  const canDecide = Boolean(user?.permissions.includes('moderation:approve'))

  const latest = useRef(0)
  const load = useCallback(async () => {
    const seq = ++latest.current
    setLoading(true); setError('')
    try {
      const params = new URLSearchParams({ limit: '200' })
      if (status) params.set('status', status)
      if (search) params.set('q', search)
      const data = await api.get<Page<ModerationItem>>(`/moderation?${params}`)
      if (seq !== latest.current) return
      setItems(data.items); setTotal(data.total || 0)
    } catch (err) { if (seq === latest.current) setError(errorMessage(err)) } finally { if (seq === latest.current) setLoading(false) }
  }, [search, status])

  useEffect(() => { void load() }, [load])

  function submitSearch(event: FormEvent) {
    event.preventDefault(); setSearch(query.trim())
  }

  return <div className="space-y-5">
    <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
      <form onSubmit={submitSearch} className="flex flex-1 gap-2 sm:max-w-xl">
        <div className="relative flex-1"><Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-muted-foreground" /><Input aria-label="Поиск в moderation queue" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="CVE, заголовок или чат" className="h-10 bg-card pl-9 text-xs" /></div>
        <Button type="submit" variant="outline">Найти</Button>
      </form>
      <div className="flex gap-2">
        <select aria-label="Статус модерации" value={status} onChange={(event) => setStatus(event.target.value)} className="h-10 rounded-md border border-input bg-card px-3 text-xs"><option value="PENDING">Ожидают решения</option><option value="APPROVED">Одобренные</option><option value="REJECTED">Отклонённые</option><option value="ARCHIVED">Архив прямых каналов</option></select>
        <Button variant="outline" size="icon" aria-label="Обновить список" title="Обновить" onClick={() => load()} disabled={loading}><RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /></Button>
      </div>
    </div>
    <div className="flex flex-col gap-1 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between"><span>Записей: {total}</span><span>{canDecide ? 'Автоматические публикации можно найти в истории доставки' : 'У вас доступ только на просмотр'}</span></div>
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}<Button variant="outline" size="sm" onClick={() => load()} className="ml-4">Повторить</Button></div>}
    <section className="panel overflow-hidden">
      {loading && items.length === 0 ? <div className="space-y-3 p-5">{[1, 2, 3, 4].map((value) => <Skeleton key={value} className="h-16 w-full" />)}</div> : items.length === 0 ? <div className="p-12 text-center"><ClipboardCheck className="mx-auto mb-4 h-10 w-10 text-muted-foreground" strokeWidth={1.3} /><h2 className="text-sm font-semibold">{status === 'PENDING' ? 'Очередь модерации пуста' : 'Материалы не найдены'}</h2><p className="mx-auto mt-2 max-w-lg text-xs leading-5 text-muted-foreground">{status === 'PENDING' ? 'Каналы с режимом «Все новые CVE» публикуют сообщения напрямую.' : 'Измените фильтр статуса или условия поиска.'}</p></div> : <ul className="review-list divide-y">
        {items.map(item=><li key={item.id}>
          <button className="review-row" onClick={()=>setSelected(item)}>
            <span className="grid min-w-0 gap-1">
              <span className="mono font-semibold text-primary">{item.subject}</span>
              <span className="truncate text-muted-foreground">{item.chat_title}</span>
            </span>
            <span className="flex flex-wrap items-center gap-2">
              {item.severity && <Severity level={item.severity}/>}
              <StatusBadge status={item.status}/>
              <span className="text-muted-foreground">{item.status==='ARCHIVED'?'Без отправки':reasonLabels[item.reason_code] || item.reason_code}</span>
            </span>
            <span className="flex items-center justify-between gap-3 text-muted-foreground">
              {formatDate(item.created_at)}<Eye size={18} aria-hidden/>
            </span>
          </button>
        </li>)}
      </ul>}
    </section>
    <ModerationReviewDialog key={selected?.id ?? 'closed'} item={selected} canDecide={canDecide} onOpenChange={(open) => !open && setSelected(null)} onDecided={load} />
  </div>
}
