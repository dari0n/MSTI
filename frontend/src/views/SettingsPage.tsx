'use client'

import { useEffect, useState, type FormEvent } from 'react'
import { QuietHours } from '@/components/QuietHours'
import { KeyRound, LoaderCircle, RotateCcw, Save, ShieldAlert, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { MFAEnrollmentFlow } from '@/components/MFAEnrollmentFlow'
import { ReasonDialog } from '@/components/ReasonDialog'
import { api, errorMessage } from '@/lib/api'
import { useAuth } from '@/hooks/useAuth'
import type { MFAEnrollment, Settings } from '@/types'

export default function SettingsPage() {
  const { user, resetMfa, logout } = useAuth()
  const [settings, setSettings] = useState<Settings | null>(null)
  const [timezone, setTimezone] = useState('')
  const [language, setLanguage] = useState('')
  const [dialog, setDialog] = useState<'publish' | 'general' | null>(null)
  const [mfaDialog, setMfaDialog] = useState(false)
  const [enrollment, setEnrollment] = useState<MFAEnrollment | null>(null)
  const [password, setPassword] = useState('')
  const [reason, setReason] = useState('')
  const [mfaError, setMfaError] = useState('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  async function load() {
    setLoading(true)
    try {
      const data = await api.get<Settings>('/settings')
      setSettings(data); setTimezone(data.values['system.timezone']); setLanguage(data.values['news.language'])
    } catch (err) { setError(errorMessage(err)) } finally { setLoading(false) }
  }
  useEffect(() => { void load() }, [])

  async function update(values: Record<string, unknown>, reason: string) {
    const data = await api.patch<Settings>('/settings', { values, reason })
    setSettings(data); toast.success('Настройки сохранены')
  }

  async function saveGeneral(event: FormEvent) {
    event.preventDefault(); setDialog('general')
  }

  async function submitReset(event: FormEvent) {
    event.preventDefault(); setSaving(true); setMfaError('')
    try {
      setEnrollment(await resetMfa(password, reason))
      setPassword('')
    } catch (err) { setMfaError(errorMessage(err)) }
    finally { setSaving(false) }
  }

  if (loading) return <div className="flex min-h-64 items-center justify-center"><LoaderCircle className="h-6 w-6 animate-spin text-primary" /></div>
  if (error || !settings) return <div role="alert" className="panel p-5 text-sm text-[#f3a49e]">{error || 'Настройки недоступны'}<Button variant="outline" size="sm" onClick={load} className="ml-4">Повторить</Button></div>
  const enabled = settings.values['telegram.publishing_enabled']

  return <div className="max-w-4xl space-y-6">
    <section className="panel">
      <div className="border-b border-border p-5"><h2 className="flex items-center gap-2 text-sm font-semibold"><ShieldCheck className="h-4 w-4 text-primary" />Безопасность аккаунта</h2><p className="mt-1 text-xs text-muted-foreground">{user?.email} · двухфакторная аутентификация {user?.mfa_enabled ? 'включена' : 'не включена'}.</p></div>
      <div className="flex flex-col gap-5 p-5 sm:flex-row sm:items-center sm:justify-between"><div><div className="text-sm font-medium">Сброс второго фактора</div><p className="mt-1 max-w-xl text-xs leading-5 text-muted-foreground">Используйте при потере или замене authenticator. Потребуется пароль; остальные сессии будут отозваны. Защита не отключается — новый QR-код нужно подтвердить сразу.</p></div><Button type="button" variant="outline" disabled={!user?.mfa_enabled} onClick={() => { setMfaDialog(true); setMfaError('') }}><RotateCcw className="mr-2 h-4 w-4" />Сбросить MFA</Button></div>
    </section>
    <section className="panel">
      <div className="border-b border-border p-5"><h2 className="flex items-center gap-2 text-sm font-semibold"><ShieldAlert className="h-4 w-4 text-primary" />Публикации в Telegram</h2><p className="mt-1 text-xs text-muted-foreground">Аварийный выключатель действует на все чаты и повторные попытки.</p></div>
      <div className="flex flex-col gap-5 p-5 sm:flex-row sm:items-center sm:justify-between">
        <div><div className="text-sm font-medium">Глобальная отправка</div><p className="mt-1 max-w-xl text-xs leading-5 text-muted-foreground">При отключении publisher не вызывает Telegram API. Уже поставленные задачи остаются в durable outbox и блокируются при повторной проверке.</p></div>
        <button type="button" role="switch" aria-checked={enabled} aria-label="Глобальная отправка" onClick={() => setDialog('publish')} className={`relative h-7 w-12 shrink-0 rounded-full transition-colors duration-200 ${enabled ? 'bg-primary' : 'bg-secondary'}`}><span className={`absolute left-0 top-1 h-5 w-5 rounded-full bg-[#eef5ef] transition-transform duration-200 ${enabled ? 'translate-x-6' : 'translate-x-1'}`} /></button>
      </div>
      <QuietHours values={settings.values} canWrite={!!user?.permissions.includes('settings:write')}
        save={hours=>update({'telegram.quiet_hours':hours},'Изменение тихих часов Telegram')}/>
      <div className={`border-t px-5 py-3 text-xs ${enabled ? 'border-primary/20 bg-primary/[.035] text-primary' : 'border-destructive/30 bg-destructive/[.06] text-[#f3a49e]'}`}>{enabled ? 'Публикации разрешены глобально. Доставка возможна только в включённые чаты.' : 'Глобальная остановка активна. Новые и существующие публикации блокируются.'}</div>
    </section>
    <section className="panel">
      <div className="border-b border-border p-5"><h2 className="text-sm font-semibold">Регион и язык</h2><p className="mt-1 text-xs text-muted-foreground">Общие параметры источников и уведомлений.</p></div>
      <form onSubmit={saveGeneral} className="space-y-5 p-5">
        <div className="grid gap-5 sm:grid-cols-2"><div><Label htmlFor="timezone" className="field-label">Часовой пояс IANA</Label><Input id="timezone" required value={timezone} onChange={(e) => setTimezone(e.target.value)} className="h-11 bg-background" /></div><div><Label htmlFor="language" className="field-label">Язык новостей</Label><select id="language" value={language} onChange={(e) => setLanguage(e.target.value)} className="h-11 w-full rounded-md border border-input bg-background px-3 text-sm"><option value="ru">Русский</option><option value="en">English</option></select></div></div>
        <Button type="submit" disabled={saving}><Save className="mr-2 h-4 w-4" />Сохранить параметры</Button>
      </form>
    </section>
    <section className="panel flex items-start gap-4 p-5"><KeyRound className="mt-0.5 h-5 w-5 shrink-0 text-muted-foreground" /><div><h2 className="text-sm font-semibold">Telegram Bot Token</h2><p className="mt-1 text-xs text-muted-foreground">Секрет задаётся только через переменную окружения <span className="mono">MAILSEC_TELEGRAM_BOT_TOKEN</span> и никогда не возвращается API.</p><div className="mt-3 text-xs font-medium">{settings.secret_metadata.telegram_bot_token.is_configured ? <span className="text-primary">Токен настроен</span> : <span className="text-[#dfc77c]">Токен не настроен — реальная доставка недоступна</span>}</div></div></section>
    <ReasonDialog open={dialog === 'publish'} onOpenChange={(open) => !open && setDialog(null)} title={enabled ? 'Остановить все публикации?' : 'Возобновить публикации?'} description={enabled ? 'Publisher прекратит обращения к Telegram API для всех чатов.' : 'Разрешённые чаты снова смогут получать сообщения.'} confirmLabel={enabled ? 'Остановить отправку' : 'Возобновить отправку'} destructive={enabled} onConfirm={(reason) => update({ 'telegram.publishing_enabled': !enabled }, reason)} />
    <ReasonDialog open={dialog === 'general'} onOpenChange={(open) => !open && setDialog(null)} title="Сохранить общие параметры?" description={`Часовой пояс: ${timezone}; язык: ${language}.`} confirmLabel="Сохранить" onConfirm={async (reason) => { setSaving(true); try { await update({ 'system.timezone': timezone, 'news.language': language }, reason) } finally { setSaving(false) } }} />
    <Dialog open={mfaDialog} onOpenChange={(open) => { if (!open && !enrollment) { setMfaDialog(false); setPassword(''); setReason('') } }}>
      <DialogContent showCloseButton={!enrollment} onEscapeKeyDown={(event) => enrollment && event.preventDefault()} onPointerDownOutside={(event) => enrollment && event.preventDefault()} className="max-h-[92dvh] overflow-y-auto sm:max-w-xl">
        <DialogHeader><DialogTitle>{enrollment ? 'Привяжите новый authenticator' : 'Сбросить второй фактор?'}</DialogTitle><DialogDescription>{enrollment ? 'Текущая сессия ожидает подтверждения нового TOTP. Остальные сессии уже отозваны.' : 'Старый секрет и recovery codes перестанут работать. Для продолжения нужен текущий пароль.'}</DialogDescription></DialogHeader>
        {enrollment ? <MFAEnrollmentFlow initialEnrollment={enrollment} onComplete={() => { setMfaDialog(false); setEnrollment(null); setReason(''); toast.success('Новый второй фактор подключён') }} onCancel={() => { void logout() }} /> : <form onSubmit={submitReset} className="space-y-4">
          <div><Label htmlFor="mfa-password" className="field-label">Текущий пароль</Label><Input id="mfa-password" type="password" required autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} className="h-11" /></div>
          <div><Label htmlFor="mfa-reason" className="field-label">Причина сброса</Label><Input id="mfa-reason" required minLength={3} maxLength={1000} value={reason} onChange={(event) => setReason(event.target.value)} placeholder="Например, утерян телефон" className="h-11" /></div>
          {mfaError && <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-[#f3a49e]">{mfaError}</div>}
          <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end"><Button type="button" variant="outline" onClick={() => setMfaDialog(false)}>Отмена</Button><Button type="submit" variant="destructive" disabled={saving}>{saving && <LoaderCircle className="mr-2 h-4 w-4 animate-spin" />}Сбросить и показать QR</Button></div>
        </form>}
      </DialogContent>
    </Dialog>
  </div>
}
