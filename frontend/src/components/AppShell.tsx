'use client'

import type { ReactNode } from 'react'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { Activity, Bug, ClipboardCheck, FileClock, LayoutDashboard, LogOut, Rss, Send, Settings, ShieldCheck, UsersRound } from 'lucide-react'
import { toast } from 'sonner'
import { errorMessage } from '@/lib/api'
import { useAuth } from '@/hooks/useAuth'

const navigation = [
  { to: '/', label: 'Обзор', icon: LayoutDashboard, permission: 'dashboard:read' },
  { to: '/vulnerabilities', label: 'Уязвимости', icon: Bug, permission: 'vulnerability:read' },
  { to: '/sources', label: 'Источники', icon: Rss, permission: 'source:read' },
  { to: '/moderation', label: 'Модерация', icon: ClipboardCheck, permission: 'moderation:read' },
  { to: '/chats', label: 'Telegram-чаты', icon: Send, permission: 'telegram:read' },
  { to: '/users', label: 'Пользователи', icon: UsersRound, permission: 'user:read' },
  { to: '/audit', label: 'Аудит', icon: FileClock, permission: 'audit:read' },
  { to: '/settings', label: 'Настройки', icon: Settings, permission: 'settings:read' },
]

const titles: Record<string, [string, string]> = {
  '/': ['Обзор системы', 'Состояние инфраструктуры и публикаций'],
  '/vulnerabilities': ['Уязвимости', 'Каноническая лента CVE и официальные оценки'],
  '/sources': ['Источники разведки', 'Официальные feeds, расписание и состояние сбора'],
  '/moderation': ['Модерация', 'Проверка intelligence-уведомлений перед публикацией'],
  '/chats': ['Telegram-чаты', 'Whitelist получателей и история доставки'],
  '/users': ['Пользователи', 'Учётные записи, роли и контроль доступа'],
  '/audit': ['Журнал аудита', 'Неизменяемая история действий пользователей и системы'],
  '/settings': ['Настройки', 'Глобальные параметры платформы'],
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth()
  const pathname = usePathname() || '/'
  const [title, subtitle] = titles[pathname] || titles['/']
  const available = navigation.filter((item) => user?.permissions.includes(item.permission))
  const isActive = (to: string) => to === '/' ? pathname === '/' : pathname.startsWith(to)

  async function signOut() {
    try { await logout() } catch (error) { toast.error(errorMessage(error)) }
  }

  return <div className="min-h-dvh bg-background md:flex">
    <aside className="hidden w-60 shrink-0 flex-col border-r border-border bg-[#0d1014] md:flex md:min-h-dvh">
      <div className="flex h-20 items-center gap-3 border-b border-border px-6"><ShieldCheck className="h-7 w-7 text-primary" strokeWidth={1.7} /><div><div className="text-sm font-bold tracking-tight">MailSec</div><div className="text-[10px] font-medium tracking-[.18em] text-muted-foreground">INTELLIGENCE</div></div></div>
      <nav className="flex-1 space-y-1 px-3 py-6" aria-label="Основная навигация">{available.map(({ to, label, icon: Icon }) => <Link key={to} href={to} className={`flex min-h-11 items-center gap-3 rounded-md px-3 text-sm transition-colors duration-150 ${isActive(to) ? 'bg-accent font-semibold text-primary' : 'text-muted-foreground hover:bg-secondary hover:text-foreground'}`}><Icon className="h-4 w-4" />{label}</Link>)}</nav>
      <div className="border-t border-border p-5"><div className="mb-4 flex items-center gap-2 text-xs text-muted-foreground"><span className="status-dot text-primary" />Ядро системы активно</div><div className="truncate text-xs font-medium">{user?.email}</div><div className="mb-4 text-[11px] text-muted-foreground">{user?.roles.join(', ')}</div><button onClick={signOut} className="flex min-h-10 w-full items-center gap-2 rounded-md px-2 text-xs text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"><LogOut className="h-4 w-4" />Выйти из системы</button></div>
    </aside>
    <div className="min-w-0 flex-1">
      <div className="flex min-h-16 items-center justify-between gap-4 border-b border-border bg-[#0d1014] px-4 md:hidden"><div className="flex items-center gap-2"><ShieldCheck className="h-6 w-6 text-primary" /><span className="font-bold">MailSec</span></div><button onClick={signOut} className="table-button" aria-label="Выйти"><LogOut className="h-5 w-5" /></button></div>
      <nav className="flex overflow-x-auto border-b border-border px-3 md:hidden" aria-label="Мобильная навигация">{available.map(({ to, label, icon: Icon }) => <Link key={to} href={to} className={`flex min-h-12 shrink-0 items-center gap-2 border-b-2 px-3 text-xs ${isActive(to) ? 'border-primary text-primary' : 'border-transparent text-muted-foreground'}`}><Icon className="h-4 w-4" />{label}</Link>)}</nav>
      <header className="flex flex-col gap-4 border-b border-border px-5 py-6 sm:flex-row sm:items-center sm:justify-between md:px-8"><div><h1 className="page-title">{title}</h1><p className="mt-1 text-sm text-muted-foreground">{subtitle}</p></div><div className="flex items-center gap-2 text-xs text-muted-foreground"><Activity className="h-4 w-4 text-primary" />Phase 2 · Intelligence Sources</div></header>
      <main className="p-5 md:p-8">{children}</main>
    </div>
  </div>
}
