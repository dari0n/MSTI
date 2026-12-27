'use client'

import { useEffect, useState } from 'react'
import { ArrowRight, CheckCircle2, CircleAlert, ClipboardCheck, Clock3, RefreshCw, Send, ShieldCheck } from 'lucide-react'
import CollectionPanel from '@/components/CollectionPanel'
import { HomeLayout } from '@/components/HomeLayout'
import { AutoPosts } from '@/components/TelegramPosts'
import Link from 'next/link'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { api, errorMessage } from '@/lib/api'
import type { DashboardSummary, Publication } from '@/types'
import { formatDate, StatusBadge } from '@/components/StatusBadge'

export default function Dashboard() {
  const [revision, setRevision] = useState(0)
  const [summary, setSummary] = useState<DashboardSummary | null>(null)
  const [publications, setPublications] = useState<Publication[]>([])
  const [postsFailed,setPostsFailed] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    async function load() {
      const [stats, posts] = await Promise.allSettled([
        api.get<DashboardSummary>('/dashboard/summary'),
        api.get<Publication[]>('/telegram/publications?limit=6'),
      ])
      if (!active) return
      const errors = []
      if (stats.status === 'fulfilled') setSummary(stats.value)
      else errors.push('Сводка · ' + errorMessage(stats.reason))
      setPostsFailed(posts.status === 'rejected')
      if (posts.status === 'fulfilled') setPublications(posts.value)
      else errors.push('Публикации · ' + errorMessage(posts.reason))
      setError(errors.join(' / '))
      setLoading(false)
    }
    void load()
    return () => { active = false }
  }, [revision])

  const stats = [
    { label: 'На модерации', value: summary?.moderation_pending, detail: 'Открыть очередь', icon: ClipboardCheck, href: '/moderation', color: 'text-[#dfc77c]' },
    { label: 'Ошибки доставки', value: summary?.publications_failed, detail: 'Проверить чаты', icon: CircleAlert, href: '/chats', color: summary?.publications_failed ? 'text-[#f3a49e]' : 'text-muted-foreground' },
    { label: 'В очереди', value: summary?.publications_pending, detail: 'Ожидают отправки', icon: Clock3, href: '/chats', color: 'text-muted-foreground' },
    { label: 'Доставлено', value: summary?.publications_sent, detail: 'За всё время', icon: CheckCircle2, href: '/chats', color: 'text-primary' },
    { label: 'Telegram-чаты', value: summary?.total_chats, detail: summary ? `Разрешено · ${summary.enabled_chats}` : 'Получатели', icon: ShieldCheck, href: '/chats', color: 'text-primary' },
  ]

  return <div className="space-y-6">
    <div className="flex items-center justify-between">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">Публикации и чаты · за всё время</div>
      <Button variant="outline" size="sm" onClick={() => { setRevision(n => n + 1); setLoading(true); setError('') }} disabled={loading}><RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Обновить</Button>
    </div>
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}</div>}
    <HomeLayout blocks={{
      auto:<AutoPosts key={revision} />,
      quick:<nav className="panel flex flex-wrap gap-4 p-4 text-sm text-primary">
        <Link href="/vulnerabilities">Свежие записи</Link>
        <Link href="/vulnerabilities?view=changed">Обновления избранного</Link>
        <Link href="/statistics">Тепловая карта</Link>
        <Link href="/help">Инструкция</Link>
      </nav>,
      stats:<section className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-5" aria-label="Ключевые показатели">
      {stats.map(({ label, value, detail, icon: Icon, color, href }) => <Link key={label} href={href} className="panel group p-4 transition-colors hover:border-primary/60">
        <div className="flex items-start justify-between"><span className="text-xs font-medium text-muted-foreground">{label}</span><Icon className={`h-5 w-5 ${color}`} strokeWidth={1.7} /></div>
        {loading && value === undefined ? <Skeleton className="mt-4 h-9 w-16" /> : <div className="mt-3 text-3xl font-semibold tracking-[-.04em]">{value ?? '—'}</div>}
        <div className="mt-1 text-xs text-muted-foreground group-hover:text-primary">{detail}</div>
      </Link>)}
    </section>,
    sources:<CollectionPanel revision={revision} />,
    posts:<section className="panel">
      <div className="flex items-center justify-between border-b border-border px-5 py-4"><div><h2 className="text-sm font-semibold">Последние публикации</h2><p className="mt-1 text-xs text-muted-foreground">Шесть последних уведомлений и тестовых сообщений</p></div><Send className="h-4 w-4 text-muted-foreground" /></div>
      {loading ? <div className="space-y-3 p-5">{[1, 2, 3].map((i) => <Skeleton key={i} className="h-12 w-full" />)}</div> : postsFailed && !publications.length ? <p className="p-5">История недоступна</p> : publications.length === 0 ? <div className="px-5 py-12 text-center"><Send className="mx-auto mb-4 h-8 w-8 text-muted-foreground" strokeWidth={1.4} /><p className="text-sm font-medium">Публикаций пока нет</p><p className="mt-1 text-xs text-muted-foreground">Добавьте и разрешите чат, затем отправьте тестовое сообщение.</p><Button asChild variant="outline" size="sm" className="mt-5"><Link href="/chats">Перейти к чатам<ArrowRight className="ml-2 h-4 w-4" /></Link></Button></div> : <div className="overflow-x-auto"><table className="w-full min-w-[680px] text-left text-xs"><thead className="border-b border-border text-muted-foreground"><tr><th className="px-5 py-3 font-medium">Тип</th><th className="px-5 py-3 font-medium">Статус</th><th className="px-5 py-3 font-medium">Попытки</th><th className="px-5 py-3 font-medium">Создано</th><th className="px-5 py-3 font-medium">Ошибка</th></tr></thead><tbody className="divide-y divide-border">{publications.map((item) => <tr key={item.id} className="hover:bg-secondary/30"><td className="px-5 py-4 font-medium">{item.kind === 'TEST_MESSAGE' ? 'Тестовое сообщение' : item.kind === 'VULNERABILITY_ALERT' ? `Уязвимость${item.subject ? ` · ${item.subject}` : ''}` : item.kind}</td><td className="px-5 py-4"><StatusBadge status={item.status} /></td><td className="mono px-5 py-4">{item.attempt_count}</td><td className="px-5 py-4 text-muted-foreground">{formatDate(item.created_at)}</td><td className="max-w-64 truncate px-5 py-4 text-muted-foreground" title={item.last_error || ''}>{item.last_error || '—'}</td></tr>)}</tbody></table></div>}
    </section>,
    }} />
  </div>
}
