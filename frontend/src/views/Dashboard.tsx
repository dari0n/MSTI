'use client'

import { useEffect, useState } from 'react'
import { ArrowRight, CheckCircle2, CircleAlert, ClipboardCheck, Clock3, RefreshCw, Send, ShieldCheck } from 'lucide-react'
import CollectionPanel from '@/components/CollectionPanel'
import Link from 'next/link'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { api, errorMessage } from '@/lib/api'
import type { DashboardSummary, Publication } from '@/types'
import { formatDate, StatusBadge } from '@/components/StatusBadge'

export default function Dashboard() {
  const [revision, setRevision] = useState(0)
  const [summary, setSummary] = useState<DashboardSummary | null>(null)
  const [publications, setPublications] = useState<Publication[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function load() {
    setLoading(true); setError('')
    try {
      const [summaryData, publicationData] = await Promise.all([
        api.get<DashboardSummary>('/dashboard/summary'),
        api.get<Publication[]>('/telegram/publications?limit=6'),
      ])
      setSummary(summaryData); setPublications(publicationData)
    } catch (err) { setError(errorMessage(err)); toast.error('Не удалось обновить панель') }
    finally { setLoading(false) }
  }
  useEffect(() => { void load() }, [])

  const stats = [
    { label: 'Чаты в whitelist', value: summary?.total_chats, detail: `${summary?.enabled_chats ?? 0} разрешено`, icon: ShieldCheck, color: 'text-primary' },
    { label: 'Доставлено', value: summary?.publications_sent, detail: 'Успешные публикации', icon: CheckCircle2, color: 'text-primary' },
    { label: 'В outbox', value: summary?.publications_pending, detail: 'Ожидают обработки', icon: Clock3, color: 'text-[#dfc77c]' },
    { label: 'На модерации', value: summary?.moderation_pending, detail: 'Ожидают решения', icon: ClipboardCheck, color: 'text-[#dfc77c]' },
    { label: 'Ошибки доставки', value: summary?.publications_failed, detail: 'Требуют внимания', icon: CircleAlert, color: 'text-[#f3a49e]' },
  ]

  return <div className="space-y-6">
    <div className="flex items-center justify-between">
      <div className="flex items-center gap-2 text-xs text-muted-foreground"><span className="status-dot text-primary" />Данные PostgreSQL · обновление вручную</div>
      <Button variant="outline" size="sm" onClick={() => { setRevision(n => n + 1); void load() }} disabled={loading}><RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Обновить</Button>
    </div>
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}</div>}
    <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5" aria-label="Ключевые показатели">
      {stats.map(({ label, value, detail, icon: Icon, color }) => <div key={label} className="panel p-5">
        <div className="flex items-start justify-between"><span className="text-xs font-medium text-muted-foreground">{label}</span><Icon className={`h-5 w-5 ${color}`} strokeWidth={1.7} /></div>
        {loading && value === undefined ? <Skeleton className="mt-4 h-9 w-16" /> : <div className="mt-3 text-3xl font-semibold tracking-[-.04em]">{value ?? 0}</div>}
        <div className="mt-1 text-xs text-muted-foreground">{detail}</div>
      </div>)}
    </section>
    <CollectionPanel revision={revision} />
    <section className="panel">
      <div className="flex items-center justify-between border-b border-border px-5 py-4"><div><h2 className="text-sm font-semibold">Последние публикации</h2><p className="mt-1 text-xs text-muted-foreground">Intelligence-уведомления, тесты и статусы outbox</p></div><Send className="h-4 w-4 text-muted-foreground" /></div>
      {loading ? <div className="space-y-3 p-5">{[1, 2, 3].map((i) => <Skeleton key={i} className="h-12 w-full" />)}</div> : publications.length === 0 ? <div className="px-5 py-12 text-center"><Send className="mx-auto mb-4 h-8 w-8 text-muted-foreground" strokeWidth={1.4} /><p className="text-sm font-medium">Публикаций пока нет</p><p className="mt-1 text-xs text-muted-foreground">Добавьте и разрешите чат, затем отправьте тестовое сообщение.</p><Button asChild variant="outline" size="sm" className="mt-5"><Link href="/chats">Перейти к чатам<ArrowRight className="ml-2 h-4 w-4" /></Link></Button></div> : <div className="overflow-x-auto"><table className="w-full min-w-[680px] text-left text-xs"><thead className="border-b border-border text-muted-foreground"><tr><th className="px-5 py-3 font-medium">Тип</th><th className="px-5 py-3 font-medium">Статус</th><th className="px-5 py-3 font-medium">Попытки</th><th className="px-5 py-3 font-medium">Создано</th><th className="px-5 py-3 font-medium">Ошибка</th></tr></thead><tbody className="divide-y divide-border">{publications.map((item) => <tr key={item.id} className="hover:bg-secondary/30"><td className="px-5 py-4 font-medium">{item.kind === 'TEST_MESSAGE' ? 'Тестовое сообщение' : item.kind === 'VULNERABILITY_ALERT' ? `Уязвимость${item.subject ? ` · ${item.subject}` : ''}` : item.kind}</td><td className="px-5 py-4"><StatusBadge status={item.status} /></td><td className="mono px-5 py-4">{item.attempt_count}</td><td className="px-5 py-4 text-muted-foreground">{formatDate(item.created_at)}</td><td className="max-w-64 truncate px-5 py-4 text-muted-foreground" title={item.last_error || ''}>{item.last_error || '—'}</td></tr>)}</tbody></table></div>}
    </section>
    <section className="flex flex-col gap-4 rounded-lg border border-primary/20 bg-primary/[.035] p-5 sm:flex-row sm:items-center sm:justify-between">
      <div><h2 className="text-sm font-semibold">Источники разведки подключаются к общей ленте</h2><p className="mt-1 text-xs text-muted-foreground">CISA KEV, NVD, OSV, CVE.org, GitHub Advisories, RSS/Atom и Red Hat сохраняют реальные наблюдения, состояние загрузок и историю изменений.</p></div><Button asChild variant="outline" size="sm"><Link href="/sources">Управление источниками<ArrowRight className="ml-2 h-4 w-4" /></Link></Button>
    </section>
  </div>
}
