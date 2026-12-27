'use client'

import { useRef, useCallback, useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, Eye, FileClock, RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { api, errorMessage } from '@/lib/api'
import type { AuditEntry } from '@/types'
import { formatDate } from '@/components/StatusBadge'

const actions = [
  'auth.mfa.reset', 'auth.user.register', 'auth.user.role_update', 'settings.update',
  'source.create', 'source.update', 'source.sync', 'source.delete',
  'stix.import', 'stix.review', 'stix.decision', 'tag.add', 'tag.remove', 'tag.bulk_add',
  'moderation.approve', 'moderation.reject', 'moderation.intelligence.enqueue',
  'telegram.chat.create', 'telegram.chat.update', 'telegram.chat.enable', 'telegram.chat.disable',
  'telegram.chat.remove', 'telegram.chat.auto_disable', 'telegram.chat.block', 'telegram.chat.discover',
  'telegram.command.status', 'telegram.test.enqueue', 'telegram.schedule.cancel', 'telegram.intelligence.enqueue',
]

export default function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[]>([])
  const [selected, setSelected] = useState<AuditEntry | null>(null)
  const [action, setAction] = useState('')
  const [offset, setOffset] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const limit = 50
  const [hasNext,setHasNext] = useState(false)

  const latest = useRef(0)
  const load = useCallback(async () => {
    const seq = ++latest.current
    setLoading(true); setError('')
    try {
      const data = await api.get<AuditEntry[]>(`/audit?limit=${limit + 1}&offset=${offset}${action ? `&action=${encodeURIComponent(action)}` : ''}`)
      if (seq !== latest.current) return
      setEntries(data.slice(0,limit))
      setHasNext(data.length > limit)
    }
    catch (err) { if (seq === latest.current) setError(errorMessage(err)) } finally { if (seq === latest.current) setLoading(false) }
  }, [offset, action])
  useEffect(() => { void load() }, [load])

  return <div className="space-y-5">
    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <select aria-label="Фильтр по действию" value={action} onChange={(e) => { setAction(e.target.value); setOffset(0) }} className="h-10 rounded-md border border-input bg-card px-3 text-xs sm:w-80"><option value="">Все действия</option>{actions.map((item) => <option key={item} value={item}>{item}</option>)}</select>
      <Button variant="outline" size="sm" onClick={load} disabled={loading}><RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Обновить</Button>
    </div>
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}</div>}
    <section className="panel overflow-hidden">
      {loading ? <div className="space-y-3 p-5">{[1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-12 w-full" />)}</div> : entries.length === 0 ? <div className="p-12 text-center"><FileClock className="mx-auto mb-4 h-8 w-8 text-muted-foreground" /><p className="text-sm">Записи не найдены</p><p className="mt-1 text-xs text-muted-foreground">Измените фильтр или выполните действие в системе.</p></div> : <div className="overflow-x-auto"><table className="w-full min-w-[820px] text-left text-xs"><thead className="border-b border-border bg-secondary/20 text-muted-foreground"><tr><th className="px-5 py-3 font-medium">Время</th><th className="px-5 py-3 font-medium">Действие</th><th className="px-5 py-3 font-medium">Объект</th><th className="px-5 py-3 font-medium">Инициатор</th><th className="px-5 py-3 font-medium">Причина</th><th className="w-14 px-3 py-3"><span className="sr-only">Детали</span></th></tr></thead><tbody className="divide-y divide-border">{entries.map((entry) => <tr key={entry.id} className="hover:bg-secondary/30"><td className="whitespace-nowrap px-5 py-4 text-muted-foreground">{formatDate(entry.created_at)}</td><td className="mono px-5 py-4 text-foreground">{entry.action}</td><td className="px-5 py-4"><div>{entry.target_type}</div><div className="mono max-w-40 truncate text-[10px] text-muted-foreground">{entry.target_id}</div></td><td className="px-5 py-4 text-muted-foreground">{entry.actor_type}</td><td className="max-w-56 truncate px-5 py-4 text-muted-foreground" title={entry.reason || ''}>{entry.reason || '—'}</td><td className="px-3 py-3"><button className="table-button" onClick={() => setSelected(entry)} aria-label={`Подробнее: ${entry.action}`}><Eye className="h-4 w-4" /></button></td></tr>)}</tbody></table></div>}
      <div className="flex items-center justify-between border-t border-border px-5 py-3"><span className="text-xs text-muted-foreground">{entries.length ? `Записи ${offset + 1}–${offset + entries.length}` : 'Нет записей'}</span><div className="flex gap-1"><button className="table-button" disabled={offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - limit))} aria-label="Предыдущая страница"><ChevronLeft className="h-4 w-4" /></button><button className="table-button" disabled={!hasNext || loading} onClick={() => setOffset(offset + limit)} aria-label="Следующая страница"><ChevronRight className="h-4 w-4" /></button></div></div>
    </section>
    <Dialog open={Boolean(selected)} onOpenChange={(open) => !open && setSelected(null)}><DialogContent className="max-h-[85dvh] overflow-y-auto border-border bg-popover sm:max-w-2xl"><DialogHeader><DialogTitle className="mono text-base">{selected?.action}</DialogTitle><DialogDescription>{selected && formatDate(selected.created_at)} · {selected?.target_type}</DialogDescription></DialogHeader>{selected && <div className="space-y-4 text-xs"><div><div className="mb-1 text-muted-foreground">ID объекта</div><div className="mono break-all">{selected.target_id}</div></div><div><div className="mb-1 text-muted-foreground">Причина</div><div>{selected.reason || 'Не указана'}</div></div><div><div className="mb-1 text-muted-foreground">До изменения</div><pre className="mono max-h-56 overflow-auto rounded-md border border-border bg-background p-4 text-[11px] leading-5">{JSON.stringify(selected.before_json, null, 2) || 'null'}</pre></div><div><div className="mb-1 text-muted-foreground">После изменения</div><pre className="mono max-h-56 overflow-auto rounded-md border border-border bg-background p-4 text-[11px] leading-5">{JSON.stringify(selected.after_json, null, 2) || 'null'}</pre></div></div>}</DialogContent></Dialog>
  </div>
}
