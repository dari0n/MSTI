'use client'

import { useEffect, useState, type ReactNode } from 'react'
import Link from 'next/link'
import { usePathname, useRouter } from 'next/navigation'
import { ArrowUpRight, BookOpen, LogOut, Menu, Search, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { errorMessage } from '@/lib/api'
import { availableSections, sectionAt, type Section } from '@/lib/sections'
import { useAuth } from '@/hooks/useAuth'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from '@/components/ui/sheet'

function Navigation({ items, active, close }: { items: Section[]; active?: Section; close?: () => void }) {
  return <nav aria-label="Основная навигация" className="min-h-0 flex-1 space-y-6 overflow-y-auto px-3 py-5">
    {[...new Set(items.map(s => s.group))].map(group => <div key={group}>
      <p className="mb-2 px-3 text-[11px] font-semibold uppercase tracking-[.12em] text-muted-foreground">{group}</p>
      {items.filter(s => s.group === group).map(({ to, label, icon: Icon }) =>
        <Link key={to} href={to} onClick={close} aria-current={to === active?.to ? 'page' : undefined}
          className="my-0.5 flex min-h-10 items-center gap-3 rounded-lg px-3 text-sm text-muted-foreground hover:bg-secondary hover:text-foreground aria-[current=page]:bg-accent aria-[current=page]:font-semibold aria-[current=page]:text-primary">
          <Icon size={17} aria-hidden />{label}
        </Link>)}
    </div>)}
  </nav>
}

function Finder({ permissions }: { permissions: string[] }) {
  const [open, setOpen] = useState(false)
  const [term, setTerm] = useState('')
  const router = useRouter()
  useEffect(() => {
    function show(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && (event.code === 'KeyK' || event.key.toLowerCase() === 'k') &&
          !document.querySelector('[role="dialog"]')) {
        event.preventDefault()
        setTerm('')
        setOpen(true)
      }
    }
    window.addEventListener('keydown', show)
    return () => window.removeEventListener('keydown', show)
  }, [])
  const hits = availableSections(permissions, term)
  const query = term.trim()
  const searchUrl = query && permissions.includes('vulnerability:read')
    ? '/vulnerabilities?q=' + encodeURIComponent(query) : ''
  const target = hits[0]?.to || searchUrl
  return <>
    <button data-tour="finder" aria-label="Быстрый поиск" onClick={() => { setTerm(''); setOpen(true) }}
      className="flex h-10 items-center gap-2 rounded-lg border bg-card px-3 text-xs text-muted-foreground hover:border-primary">
      <Search size={16} /><span className="hidden lg:inline">Раздел или CVE</span>
      <kbd className="ml-3 hidden text-[11px] lg:inline">⌘K / Ctrl K</kbd>
    </button>
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="max-h-[85dvh] overflow-y-auto">
        <DialogTitle>Быстрый поиск</DialogTitle>
        <DialogDescription>Откройте раздел или найдите запись в ленте уязвимостей.</DialogDescription>
        <form onSubmit={e => { e.preventDefault(); if (target) { setOpen(false); router.push(target) } }}>
          <input autoFocus aria-label="Раздел или CVE" maxLength={200} placeholder="Например, STIX или CVE-2024-3094"
            className="w-full rounded-lg border bg-card p-3 text-sm" value={term} onChange={e => setTerm(e.target.value)} />
        </form>
        <div>
          {hits.map(({ to, label, icon: Icon }) => <Link href={to} key={to} onClick={() => setOpen(false)}
            className="flex items-center gap-3 rounded-md p-2.5 text-sm hover:bg-accent"><Icon size={16} />{label}</Link>)}
          {searchUrl && <Link href={searchUrl} onClick={() => setOpen(false)} className="flex items-center gap-2 break-all border-t pt-3 text-sm text-primary">
            <ArrowUpRight className="shrink-0" size={16} />Искать «{query}» в уязвимостях</Link>}
          {!target && <p>Нет доступных разделов</p>}
        </div>
      </DialogContent>
    </Dialog>
  </>
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth()
  const [menu, setMenu] = useState(false)
  const path = usePathname() || '/'
  const active = sectionAt(path)
  const permissions = user?.permissions ?? []
  const items = availableSections(permissions)
  const allowed = active && items.includes(active)

  async function signOut() {
    try { await logout() } catch (error) { toast.error(errorMessage(error)) }
  }
  const revision = process.env.NEXT_PUBLIC_MSTI_REVISION
  const account = <div className="flex items-center gap-2 border-t p-4">
    <div className="min-w-0 flex-1"><p className="truncate text-xs">{user?.email}</p>
      <p className="mt-1 text-[11px] text-muted-foreground">{user?.roles.join(', ')}</p>
      {revision && <p className="mt-1 truncate font-mono text-[11px] text-muted-foreground" title={revision}>
        Сборка {revision.slice(0, 8)}
      </p>}
    </div>
    <button onClick={signOut} className="table-button" title="Выйти из системы" aria-label="Выйти из системы"><LogOut size={17} /></button>
  </div>
  return <div className="min-h-dvh md:flex">
    <a className="sr-only focus:not-sr-only focus:fixed focus:z-50 focus:bg-card focus:p-3" href="#main">Перейти к содержимому</a>
    <aside className="app-sidebar sticky top-0 hidden h-dvh w-56 shrink-0 flex-col border-r bg-background md:flex xl:w-60">
      <div className="flex items-center gap-3 border-b px-6 py-5">
        <ShieldCheck className="text-primary" size={27} />
        <div className="font-bold leading-snug">MailSec<div className="text-[10px] font-medium tracking-[.2em] text-muted-foreground">INTELLIGENCE</div></div>
      </div>
      <Navigation items={items} active={active} />{account}
    </aside>
    <div className="min-w-0 flex-1">
      <header className="border-b">
        <div className="mx-auto flex max-w-[1920px] min-w-0 items-center gap-3 px-4 py-5 lg:px-8">
          <Sheet open={menu} onOpenChange={setMenu}>
            <SheetTrigger aria-label="Открыть меню" className="table-button shrink-0 md:hidden"><Menu size={20} /></SheetTrigger>
            <SheetContent side="left" className="gap-0" aria-describedby={undefined}>
              <SheetTitle className="border-b p-5">MailSec Intelligence</SheetTitle>
              <Navigation items={items} active={active} close={() => setMenu(false)} />{account}
            </SheetContent>
          </Sheet>
          <div className="min-w-0 flex-1">
            <h1 className="page-title break-words max-sm:text-lg">{allowed ? active.title || active.label : 'Раздел недоступен'}</h1>
            {allowed && <p className="mt-1 hidden text-sm text-muted-foreground sm:block">{active.description}</p>}
          </div>
          <Finder permissions={permissions} />
          {allowed && path !== '/help' && <Link className="table-button shrink-0" href={'/help#' + (active.to.slice(1) || 'overview')} aria-label="Помощь по разделу" title="Помощь по разделу"><BookOpen size={19} /></Link>}
        </div>
      </header>
      <main id="main" className="mx-auto max-w-[1920px] min-w-0 p-3 md:p-4 xl:p-6">
        {allowed ? children : <p className="panel p-5">Проверьте права доступа. <Link className="text-primary" href="/help">Открыть инструкцию</Link></p>}
      </main>
    </div>
  </div>
}
