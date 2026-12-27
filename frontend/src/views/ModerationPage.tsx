'use client'

import { Severity } from '@/components/Risk'
import { useRef, useCallback, useEffect, useState, type FormEvent } from 'react'
import { ClipboardCheck, Eye, RefreshCw, Search, ShieldAlert } from 'lucide-react'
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
        <select aria-label="Статус модерации" value={status} onChange={(event) => setStatus(event.target.value)} className="h-10 rounded-md border border-input bg-card px-3 text-xs"><option value="PENDING">Ожидают решения</option><option value="APPROVED">Одобренные</option><option value="REJECTED">Отклонённые</option><option value="">Все статусы</option></select>
        <Button variant="outline" size="icon" aria-label="Обновить moderation queue" title="Обновить" onClick={() => load()} disabled={loading}><RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /></Button>
      </div>
    </div>
    <div className="flex flex-col gap-1 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between"><span>Записей: {total}</span><span>{canDecide ? 'Решения требуют причины и подтверждения версии записи' : 'У вас доступ только на просмотр'}</span></div>
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}<Button variant="outline" size="sm" onClick={() => load()} className="ml-4">Повторить</Button></div>}
    <section className="panel overflow-hidden">
      {loading && items.length === 0 ? <div className="space-y-3 p-5">{[1, 2, 3, 4].map((value) => <Skeleton key={value} className="h-16 w-full" />)}</div> : items.length === 0 ? <div className="p-12 text-center"><ClipboardCheck className="mx-auto mb-4 h-10 w-10 text-muted-foreground" strokeWidth={1.3} /><h2 className="text-sm font-semibold">{status === 'PENDING' ? 'Очередь модерации пуста' : 'Материалы не найдены'}</h2><p className="mx-auto mt-2 max-w-lg text-xs leading-5 text-muted-foreground">{status === 'PENDING' ? 'Сюда попадут уведомления для чатов с подтверждением и записи без официального CVSS. Автоматическая отправка без CVSS запрещена.' : 'Измените фильтр статуса или условия поиска.'}</p></div> : <div className="overflow-x-auto"><table className="w-full min-w-[980px] text-left text-xs"><thead className="border-b border-border bg-secondary/20 text-muted-foreground"><tr><th className="px-5 py-3 font-medium">Материал</th><th className="px-5 py-3 font-medium">Причина</th><th className="px-5 py-3 font-medium">Чат</th><th className="px-5 py-3 font-medium">Severity</th><th className="px-5 py-3 font-medium">Статус</th><th className="px-5 py-3 font-medium">Добавлено</th><th className="px-5 py-3 text-right font-medium">Проверка</th></tr></thead><tbody className="divide-y divide-border">{items.map((item) => <tr key={item.id} className="hover:bg-secondary/30"><td className="max-w-72 px-5 py-4"><div className="mono text-xs font-semibold text-primary">{item.subject}</div><div className="mt-1 truncate text-[11px] text-muted-foreground" title={item.title}>{item.title}</div><div className="mono mt-1 text-[10px] text-muted-foreground">revision {item.vulnerability_revision}</div></td><td className="px-5 py-4"><span className={`inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-[10px] ${item.reason_code === 'APPROVAL_REQUIRED' ? 'bg-secondary text-muted-foreground' : 'bg-[#dfc77c]/10 text-[#dfc77c]'}`}><ShieldAlert className="h-3 w-3" />{reasonLabels[item.reason_code] || item.reason_code}</span></td><td className="max-w-44 px-5 py-4"><div className="truncate font-medium" title={item.chat_title}>{item.chat_title}</div><div className="mono mt-1 text-[10px] text-muted-foreground">{item.telegram_chat_id}</div></td><td className="px-5 py-4">{item.severity ? <Severity level={item.severity} /> : <span className="text-[#dfc77c]">Не назначен</span>}</td><td className="px-5 py-4"><StatusBadge status={item.status} /></td><td className="whitespace-nowrap px-5 py-4 text-muted-foreground">{formatDate(item.created_at)}</td><td className="px-5 py-3 text-right"><Button variant="outline" size="sm" aria-label={`Проверить: ${item.subject}`} onClick={() => setSelected(item)}><Eye className="mr-2 h-4 w-4" />Проверить</Button></td></tr>)}</tbody></table></div>}
    </section>
    <ModerationReviewDialog key={selected?.id ?? 'closed'} item={selected} canDecide={canDecide} onOpenChange={(open) => !open && setSelected(null)} onDecided={load} />
  </div>
}
