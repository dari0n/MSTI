'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import { useAuth } from '@/hooks/useAuth'
import { TelegramPreview } from '@/components/TelegramPreview'
import { History, RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { api, errorMessage } from '@/lib/api'
import type { Chat, Publication } from '@/types'
import { formatDate, StatusBadge } from '@/components/StatusBadge'

export function HistoryDialog({ chat, onOpenChange }: { chat: Chat | null; onOpenChange: () => void }) {
  const canWrite=useAuth().user?.permissions.includes('telegram:write')
  const [items, setItems] = useState<Publication[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const request = useRef(0)
  const load = useCallback(async (silent = false) => {
    if (!chat) return
    const current = ++request.current
    if (!silent) setLoading(true)
    setError('')
    try { const result = await api.get<Publication[]>(`/telegram/chats/${chat.id}/publications?limit=100`)
      if(current === request.current) setItems(result)
    }
    catch (err) { if(current === request.current) setError(errorMessage(err)) } finally { if (current === request.current) setLoading(false) }
  }, [chat])
  useEffect(() => { if (chat) void load() }, [chat, load])
  useEffect(() => {
    if (!chat || loading || error) return
    const pending = items.filter(item=>['PENDING','SENDING','RETRY_SCHEDULED','QUEUED','RUNNING'].includes(item.status))
    if (!pending.length) return
    const waiting = pending.every(item=>item.next_attempt_at && Date.parse(item.next_attempt_at)>Date.now()+5000)
    const timer = window.setTimeout(() => { void load(true) }, waiting ? 30000 : 3000)
    return () => window.clearTimeout(timer)
  }, [chat, items, load, loading, error])

  async function cancel(item:Publication) {
    if(!window.confirm('Отменить публикацию '+(item.subject||'')+'?'))return
    try {
      await api.post('/telegram/publications/'+item.id+'/cancel')
      await load()
    } catch(e){setError(errorMessage(e))}
  }

  return <Dialog open={Boolean(chat)} onOpenChange={(open) => !open && onOpenChange()}><DialogContent className="publication-history max-h-[85dvh] overflow-y-auto border-border bg-popover sm:max-w-3xl"><DialogHeader><DialogTitle>История публикаций</DialogTitle><DialogDescription>{chat?.title} · <span className="mono">{chat?.telegram_chat_id}</span></DialogDescription></DialogHeader>
    <div className="flex justify-end"><Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}><RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Обновить</Button></div>
    {error && <div role="alert" className="rounded-md border border-destructive/40 p-3 text-xs text-[#f3a49e]">{error}</div>}
    {loading ? <div className="space-y-3">{[1, 2, 3].map((i) => <Skeleton key={i} className="h-16 w-full" />)}</div> : items.length === 0 ? <div className="py-10 text-center"><History className="mx-auto mb-3 h-7 w-7 text-muted-foreground" /><p className="text-sm">Публикаций ещё не было</p></div> : <div className="space-y-3">{items.map((item) => <article key={item.id} className="rounded-md border border-border bg-card p-4"><div className="flex flex-wrap items-center justify-between gap-3"><div className="text-xs font-medium">{item.edited ? 'Изменение автопоста' : item.kind === 'CVE_HOURLY' ? 'Часовая сводка' : item.kind === 'DAILY_DIGEST' ? 'Ежедневный дайджест' : item.kind === 'TEST_MESSAGE' ? 'Тестовое сообщение' : item.kind === 'VULNERABILITY_ALERT' ? 'Уведомление об уязвимости' : item.kind}</div><StatusBadge status={item.status} /></div>{item.hourly_preview && <details className="mt-3">
      <summary className="cursor-pointer py-2 text-sm font-medium text-primary">Предпросмотр сводки</summary>
      <p className="mb-3 text-xs text-muted-foreground">Состав может измениться до отправки. Следующая попытка · {formatDate(item.next_attempt_at)}</p>
      <TelegramPreview text={item.hourly_preview} title={chat?.title}/>
    </details>}{item.subject && <div className="mono mt-2 text-xs text-primary">{item.subject}</div>}<div className="mt-3 grid gap-2 text-[11px] text-muted-foreground sm:grid-cols-3"><span>Создано: {formatDate(item.created_at)}</span><span>Попыток: {item.attempt_count}</span><span>Message ID: {item.telegram_message_id || '—'}</span></div>{item.scheduled&&item.status==='PENDING'&&<div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
      <span>Запланировано на {formatDate(item.next_attempt_at)}</span>
      {canWrite&&<Button size="sm" variant="outline" onClick={()=>cancel(item)}>Отменить публикацию</Button>}
    </div>}{item.last_error && <p className="mt-3 rounded bg-destructive/10 p-2 text-[11px] text-[#f3a49e]">{item.last_error}</p>}<div className="mono mt-3 truncate text-[10px] text-muted-foreground" title={item.delivery_key}>Delivery key: {item.delivery_key}</div></article>)}</div>}
  </DialogContent></Dialog>
}
