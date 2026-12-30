'use client'

import { Severity } from '@/components/Risk'
import { useRef, useCallback, useEffect, useState, type FormEvent } from 'react'
import { History, Pencil, Plus, Power, Search, Send, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { ChatFormDialog } from '@/components/ChatFormDialog'
import { HistoryDialog } from '@/components/HistoryDialog'
import { ReasonDialog } from '@/components/ReasonDialog'
import { StatusBadge } from '@/components/StatusBadge'
import { api, errorMessage } from '@/lib/api'
import type { Chat, Operation, Page } from '@/types'

type Action = { type: 'enable' | 'disable' | 'delete'; chat: Chat } | null

export default function ChatsPage() {
  const [chats, setChats] = useState<Chat[]>([])
  const [total, setTotal] = useState(0)
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<Chat | null>(null)
  const [history, setHistory] = useState<Chat | null>(null)
  const [action, setAction] = useState<Action>(null)
  const [testing, setTesting] = useState<string | null>(null)

  const latest = useRef(0)
  const load = useCallback(async (append = false, cursor: string | null = null) => {
    const seq = ++latest.current
    setLoading(true); setError('')
    try {
      const params = new URLSearchParams({ limit: '50', include_total: 'true' })
      if (search) params.set('q', search)
      if (status) params.set('status', status)
      if (cursor) params.set('cursor', cursor)
      const data = await api.get<Page<Chat>>(`/telegram/chats?${params}`)
      if (seq !== latest.current) return
      setChats((current) => append ? [...current, ...data.items] : data.items)
      setTotal(data.total || 0); setNextCursor(data.next_cursor)
    } catch (err) { if (seq === latest.current) setError(errorMessage(err)) } finally { if (seq === latest.current) setLoading(false) }
  }, [search, status])
  useEffect(() => { void load() }, [load])

  function submitSearch(event: FormEvent) { event.preventDefault(); setSearch(query.trim()) }
  function openCreate() { setEditing(null); setFormOpen(true) }

  async function sendTest(chat: Chat) {
    setTesting(chat.id)
    try {
      const operation = await api.post<Operation>(`/telegram/chats/${chat.id}/test`, undefined, { 'Idempotency-Key': crypto.randomUUID() })
      toast.success(`Тест поставлен в очередь: ${operation.status}`)
      setHistory(chat)
    } catch (err) { toast.error(errorMessage(err)) } finally { setTesting(null) }
  }

  async function performAction(reason: string) {
    if (!action) return
    const { type, chat } = action
    if (type === 'delete') await api.delete(`/telegram/chats/${chat.id}`, { reason })
    else await api.post<Chat>(`/telegram/chats/${chat.id}/${type}`, { reason })
    toast.success(type === 'enable' ? 'Чат разрешён для публикаций' : type === 'disable' ? 'Чат отключён' : 'Чат удалён из whitelist')
    await load()
  }

  return <div className="chat-list space-y-5">
    <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
      <form onSubmit={submitSearch} className="flex flex-1 gap-2 sm:max-w-xl"><div className="relative flex-1"><Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-muted-foreground" /><Input aria-label="Поиск чатов" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Чат или ID" className="h-10 bg-card pl-9 text-xs" /></div><Button type="submit" variant="outline">Найти</Button></form>
      <div className="flex flex-wrap gap-2"><select aria-label="Фильтр по статусу" value={status} onChange={(e) => setStatus(e.target.value)} className="h-10 rounded-md border border-input bg-card px-3 text-xs"><option value="">Все статусы</option><option value="ENABLED">Разрешённые</option><option value="DISABLED">Отключённые</option></select><Button onClick={openCreate}><Plus className="mr-2 h-4 w-4" />Добавить чат</Button></div>
    </div>
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-xs text-muted-foreground"><span>Всего чатов: {total}</span><span>Новые чаты отключены по умолчанию</span></div>
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}<Button variant="outline" size="sm" onClick={() => load()} className="ml-4">Повторить</Button></div>}
    <section className="panel overflow-hidden">
      {loading && chats.length === 0 ? <div className="space-y-3 p-5">{[1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-16 w-full" />)}</div> : chats.length === 0 ? <div className="p-12 text-center"><Send className="mx-auto mb-4 h-9 w-9 text-muted-foreground" strokeWidth={1.3} /><h2 className="text-sm font-semibold">{search || status ? 'Чаты не найдены' : 'Whitelist пока пуст'}</h2><p className="mx-auto mt-2 max-w-md text-xs leading-5 text-muted-foreground">{search || status ? 'Измените условия поиска или сбросьте фильтры.' : 'Добавьте Telegram Chat ID. До явного включения ни одна публикация не будет отправлена.'}</p>{search || status ? <Button variant="outline" size="sm" className="mt-5" onClick={() => { setQuery(''); setSearch(''); setStatus('') }}>Сбросить фильтры</Button> : <Button size="sm" className="mt-5" onClick={openCreate}><Plus className="mr-2 h-4 w-4" />Добавить первый чат</Button>}</div> : <div className="chat-table overflow-x-auto"><table className="w-full min-w-[900px] text-left text-xs"><thead className="border-b border-border bg-secondary/20 text-muted-foreground"><tr><th className="px-5 py-3 font-medium">Чат</th><th className="px-5 py-3 font-medium">Статус</th><th className="px-5 py-3 font-medium">Режим публикации</th><th className="px-5 py-3 font-medium">Приоритет</th><th className="px-5 py-3 font-medium">Версия</th><th className="px-5 py-3 text-right font-medium">Действия</th></tr></thead><tbody className="divide-y divide-border">{chats.map((chat) => <tr key={chat.id} className="hover:bg-secondary/30"><td className="px-5 py-4"><div className="max-w-56 truncate text-sm font-medium" title={chat.title}>{chat.title}</div><div className="mono mt-1 text-[11px] text-muted-foreground">{chat.telegram_chat_id}</div>{chat.description && <div className="mt-1 max-w-56 truncate text-[10px] text-muted-foreground" title={chat.description}>{chat.description}</div>}</td><td className="px-5 py-4"><StatusBadge status={chat.enabled ? 'ENABLED' : 'DISABLED'} /></td><td className="px-5 py-4 text-muted-foreground">{chat.settings.publication_mode === 'PRIORITY_CVE' ? 'CVSS ≥ 7 + сводка' : chat.settings.publication_mode === 'LIVE_CVE' ? 'Все новые CVE' : chat.settings.publication_mode === 'AUTOMATIC' ? 'Автоматически' : 'С подтверждением'}</td><td className="px-5 py-4"><div className="flex max-w-44 flex-wrap gap-1">{chat.settings.publication_mode==='PRIORITY_CVE'?<button type="button" className="min-h-10 font-medium text-primary hover:underline" onClick={()=>setHistory(chat)}>Сводка за час →</button>:chat.settings.publication_mode==='LIVE_CVE'?'Любой CVSS':chat.settings.severity.map((item) => <Severity key={item} level={item} />)}</div></td><td className="mono px-5 py-4 text-muted-foreground">v{chat.resource_version}</td><td className="px-5 py-3"><div className="flex justify-end gap-0.5"><button className="table-button" disabled={!chat.enabled || testing === chat.id} onClick={() => sendTest(chat)} title={chat.enabled ? 'Отправить тест' : 'Сначала разрешите чат'} aria-label={`Тест: ${chat.title}`}><Send className={`h-4 w-4 ${testing === chat.id ? 'animate-pulse text-primary' : ''}`} /></button><button className="table-button" onClick={() => setHistory(chat)} title="История публикаций и сводка" aria-label={`История: ${chat.title}`}><History className="h-4 w-4" /></button><button className="table-button" onClick={() => { setEditing(chat); setFormOpen(true) }} title="Редактировать" aria-label={`Редактировать: ${chat.title}`}><Pencil className="h-4 w-4" /></button><button className={`table-button ${chat.enabled ? 'hover:text-[#dfc77c]' : 'hover:text-primary'}`} onClick={() => setAction({ type: chat.enabled ? 'disable' : 'enable', chat })} title={chat.enabled ? 'Отключить' : 'Разрешить'} aria-label={`${chat.enabled ? 'Отключить' : 'Разрешить'}: ${chat.title}`}><Power className="h-4 w-4" /></button><button className="table-button hover:text-[#f3a49e]" onClick={() => setAction({ type: 'delete', chat })} title="Удалить из whitelist" aria-label={`Удалить: ${chat.title}`}><Trash2 className="h-4 w-4" /></button></div></td></tr>)}</tbody></table></div>}
      {nextCursor && <div className="border-t border-border p-4 text-center"><Button variant="outline" size="sm" disabled={loading} onClick={() => load(true, nextCursor)}>{loading ? 'Загрузка…' : 'Показать ещё'}</Button></div>}
    </section>
    <ChatFormDialog chat={editing} open={formOpen} onOpenChange={setFormOpen} onSaved={() => load()} />
    <HistoryDialog key={history?.id} chat={history} onOpenChange={() => setHistory(null)} />
    <ReasonDialog open={Boolean(action)} onOpenChange={(open) => !open && setAction(null)} title={action?.type === 'enable' ? 'Разрешить публикации в чат?' : action?.type === 'disable' ? 'Отключить чат?' : 'Удалить чат из whitelist?'} description={action ? `${action.chat.title} · ${action.chat.telegram_chat_id}. ${action.type === 'delete' ? 'Чат будет отключён и скрыт; история сохранится.' : 'Изменение вступит в силу при следующей проверке publisher.'}` : ''} confirmLabel={action?.type === 'enable' ? 'Разрешить' : action?.type === 'disable' ? 'Отключить' : 'Удалить'} destructive={action?.type !== 'enable'} onConfirm={performAction} />
  </div>
}
