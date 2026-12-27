'use client'

import { useRef, useCallback, useEffect, useState, type FormEvent } from 'react'
import { ChevronLeft, ChevronRight, RefreshCw, Search, ShieldCheck, UserRoundCog, UsersRound } from 'lucide-react'
import { toast } from 'sonner'
import { ReasonDialog } from '@/components/ReasonDialog'
import { formatDate } from '@/components/StatusBadge'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { useAuth } from '@/hooks/useAuth'
import { api, errorMessage } from '@/lib/api'
import type { ManagedUser, UserListResponse } from '@/types'

const limit = 50

export default function UsersPage() {
  const { user: currentUser } = useAuth()
  const [result, setResult] = useState<UserListResponse>({ items: [], total: 0, limit, offset: 0 })
  const [draft, setDraft] = useState('')
  const [query, setQuery] = useState('')
  const [offset, setOffset] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [pending, setPending] = useState<{ user: ManagedUser; role: 'ADMIN' | 'READ_ONLY' } | null>(null)

  const latest = useRef(0)
  const load = useCallback(async () => {
    const seq = ++latest.current
    setLoading(true); setError('')
    try {
      const params = new URLSearchParams({ limit: String(limit), offset: String(offset) })
      if (query) params.set('q', query)
      const data = await api.get<UserListResponse>(`/users?${params}`)
      if (seq === latest.current) setResult(data)
    } catch (err) { if (seq === latest.current) setError(errorMessage(err)) } finally { if (seq === latest.current) setLoading(false) }
  }, [offset, query])
  useEffect(() => { void load() }, [load])

  function search(event: FormEvent) {
    event.preventDefault()
    const normalized = draft.trim()
    if (offset !== 0) setOffset(0)
    else if (query !== normalized) setQuery(normalized)
    else void load()
  }

  async function changeRole(reason: string) {
    if (!pending) return
    const updated = await api.patch<ManagedUser>(`/users/${pending.user.id}/roles`, { role: pending.role, reason }, { 'If-Match': String(pending.user.resource_version) })
    toast.success(`${updated.email}: роль ${pending.role}`)
    await load()
  }

  return <div className="space-y-5">
    <div className="panel flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
      <div className="flex items-start gap-3"><UsersRound className="mt-0.5 h-5 w-5 shrink-0 text-primary" /><div><h2 className="text-sm font-semibold">Учётные записи и роли</h2><p className="mt-1 text-xs leading-5 text-muted-foreground">ADMIN управляет платформой. READ_ONLY только просматривает разрешённые разделы. Смена роли отзывает все сессии пользователя.</p></div></div>
      <Button variant="outline" size="sm" onClick={load} disabled={loading}><RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Обновить</Button>
    </div>
    <form onSubmit={search} className="flex flex-col gap-2 sm:flex-row"><div className="relative flex-1"><Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-muted-foreground" /><Input aria-label="Поиск пользователей" value={draft} onChange={(event) => setDraft(event.target.value)} placeholder="Email пользователя" className="h-10 bg-card pl-9" /></div><Button type="submit" variant="outline" disabled={loading}>Найти</Button></form>
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}</div>}
    <section className="panel overflow-hidden">
      {loading ? <div className="space-y-3 p-5">{[1, 2, 3].map((item) => <Skeleton key={item} className="h-14 w-full" />)}</div> : result.items.length === 0 ? <div className="p-12 text-center"><UsersRound className="mx-auto mb-4 h-8 w-8 text-muted-foreground" /><p className="text-sm">Пользователи не найдены</p><p className="mt-1 text-xs text-muted-foreground">Измените поисковый запрос или зарегистрируйте нового пользователя.</p></div> : <div className="overflow-x-auto"><table className="w-full min-w-[980px] text-left text-xs"><thead className="border-b border-border bg-secondary/20 text-muted-foreground"><tr><th className="px-5 py-3 font-medium">Пользователь</th><th className="px-5 py-3 font-medium">Роль</th><th className="px-5 py-3 font-medium">MFA</th><th className="px-5 py-3 font-medium">Статус</th><th className="px-5 py-3 font-medium">Создан</th><th className="px-5 py-3 font-medium">Версия</th><th className="px-5 py-3 text-right font-medium">Действие</th></tr></thead><tbody className="divide-y divide-border">{result.items.map((item) => {
        const isSelf = item.id === currentUser?.id
        const isAdmin = item.roles.includes('ADMIN')
        const nextRole = isAdmin ? 'READ_ONLY' as const : 'ADMIN' as const
        return <tr key={item.id} className="hover:bg-secondary/30"><td className="px-5 py-4"><div className="font-medium text-foreground">{item.email}</div>{isSelf && <div className="mt-1 text-[10px] text-muted-foreground">Текущая учётная запись</div>}</td><td className="px-5 py-4"><Badge variant="outline" className={isAdmin ? 'border-primary/30 bg-primary/10 text-primary' : 'bg-secondary text-muted-foreground'}>{isAdmin && <ShieldCheck className="mr-1 h-3 w-3" />}{item.roles.join(', ')}</Badge><div className="mt-1 text-[10px] text-muted-foreground">Прав: {item.permissions.length}</div></td><td className="px-5 py-4 text-muted-foreground">{item.mfa_enabled ? 'Подключена' : 'Требуется настройка'}</td><td className="px-5 py-4 text-muted-foreground">{item.is_active ? 'Активен' : 'Отключён'}</td><td className="whitespace-nowrap px-5 py-4 text-muted-foreground">{formatDate(item.created_at)}</td><td className="mono px-5 py-4 text-muted-foreground">v{item.resource_version}</td><td className="px-5 py-4 text-right"><Button variant="outline" size="sm" disabled={isSelf} title={isSelf ? 'Свою роль может изменить только другой администратор' : undefined} onClick={() => setPending({ user: item, role: nextRole })}><UserRoundCog className="mr-2 h-4 w-4" />{isAdmin ? 'Сделать READ_ONLY' : 'Сделать ADMIN'}</Button></td></tr>
      })}</tbody></table></div>}
      <div className="flex items-center justify-between border-t border-border px-5 py-3"><span className="text-xs text-muted-foreground">Всего: {result.total}{result.total > 0 && ` · ${offset + 1}–${offset + result.items.length}`}</span><div className="flex gap-1"><button className="table-button" disabled={offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - limit))} aria-label="Предыдущая страница"><ChevronLeft className="h-4 w-4" /></button><button className="table-button" disabled={offset + result.items.length >= result.total || loading} onClick={() => setOffset(offset + limit)} aria-label="Следующая страница"><ChevronRight className="h-4 w-4" /></button></div></div>
    </section>
    <ReasonDialog open={Boolean(pending)} onOpenChange={(open) => { if (!open) setPending(null) }} title={pending?.role === 'ADMIN' ? 'Назначить администратора' : 'Снять права администратора'} description={pending ? `${pending.user.email} получит роль ${pending.role}. Все активные сессии пользователя будут отозваны; пароль и TOTP сохранятся.` : ''} confirmLabel={pending?.role === 'ADMIN' ? 'Назначить ADMIN' : 'Назначить READ_ONLY'} destructive={pending?.role === 'READ_ONLY'} onConfirm={changeRole} />
  </div>
}
