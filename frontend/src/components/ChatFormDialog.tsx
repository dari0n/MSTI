'use client'

import { Severity } from '@/components/Risk'
import { useEffect, useState, type FormEvent } from 'react'
import { PostTemplate } from '@/components/PostTemplate'
import { LoaderCircle } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { CategoryFilterField } from '@/components/CategoryFilterField'
import { ProductFilterField } from '@/components/ProductFilterField'
import { api } from '@/lib/api'
import type { Chat, VendorProduct } from '@/types'

const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL']

interface Props {
  chat: Chat | null
  open: boolean
  onOpenChange: (open: boolean) => void
  onSaved: () => void
}

export function ChatFormDialog({ chat, open, onOpenChange, onSaved }: Props) {
  const [telegramId, setTelegramId] = useState('')
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [severity, setSeverity] = useState<string[]>(['CRITICAL', 'HIGH'])
  const [categories, setCategories] = useState<string[]>([])
  const [vendorProducts, setVendorProducts] = useState<VendorProduct[]>([])
  const [mode, setMode] = useState<'AUTOMATIC' | 'APPROVAL_REQUIRED'>('APPROVAL_REQUIRED')
  const [daily,setDaily]=useState('')
  const [signals,setSignals]=useState(false)
  const [edits,setEdits]=useState(false)
  const [template,setTemplate] = useState('')
  const [frequency, setFrequency] = useState(60)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!open) return
    setTelegramId(chat ? String(chat.telegram_chat_id) : '')
    setTitle(chat?.title || ''); setDescription(chat?.description || '')
    setSeverity(chat?.settings.severity || ['CRITICAL', 'HIGH'])
    setCategories(chat?.settings.categories || [])
    setVendorProducts(chat?.settings.vendor_products || [])
    setMode(chat?.settings.publication_mode || 'APPROVAL_REQUIRED')
    setDaily(chat?.settings.daily_at||'')
    setSignals(!!chat?.settings.signal_alerts)
    setEdits(!!chat?.settings.edit_updates)
    setTemplate(chat?.settings.post_template || '')
    setFrequency(chat?.settings.publication_frequency_seconds ?? 60)
    setError('')
  }, [chat, open])

  async function submit(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError('')
    try {
      if (chat) {
        await api.patch(`/telegram/chats/${chat.id}`, {
          title, description: description || null,
          settings: { ...chat.settings, daily_at:mode==='AUTOMATIC'?daily:'', signal_alerts:mode==='AUTOMATIC'&&signals, edit_updates:mode==='AUTOMATIC'&&edits, post_template:template, severity, categories, vendor_products: vendorProducts, publication_mode: mode, publication_frequency_seconds: frequency },
        }, { 'If-Match': `"${chat.resource_version}"` })
        toast.success('Настройки чата обновлены')
      } else {
        await api.post('/telegram/chats', { telegram_chat_id: Number(telegramId), title, description: description || null })
        toast.success('Чат добавлен в whitelist отключённым')
      }
      onSaved(); onOpenChange(false)
    } catch (err) { setError(err instanceof Error ? err.message : 'Не удалось сохранить чат') }
    finally { setBusy(false) }
  }

  return <Dialog open={open} onOpenChange={onOpenChange}><DialogContent className="max-h-[90dvh] min-w-0 overflow-y-auto border-border bg-popover sm:max-w-3xl"><form onSubmit={submit} className="min-w-0">
    <DialogHeader><DialogTitle>{chat ? 'Настройки чата' : 'Добавить Telegram-чат'}</DialogTitle><DialogDescription>{chat ? `Версия ресурса ${chat.resource_version}. Изменения защищены от конкурентной перезаписи.` : 'Новый чат будет отключён до явной проверки и разрешения администратором.'}</DialogDescription></DialogHeader>
    <div className="min-w-0 space-y-5 py-5">
      <div className="min-w-0"><Label htmlFor="telegram-id" className="field-label">Telegram Chat ID</Label><Input id="telegram-id" type="number" required disabled={Boolean(chat)} value={telegramId} onChange={(e) => setTelegramId(e.target.value)} placeholder="-1001234567890" className="mono h-11 bg-card" /><p className="mt-2 text-[11px] text-muted-foreground">ID группы или канала. Бот должен быть добавлен в чат и иметь право публикации.</p></div>
      <div className="min-w-0"><Label htmlFor="chat-title" className="field-label">Название</Label><Input id="chat-title" required maxLength={255} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Security Operations" className="h-11 bg-card" /></div>
      <div className="min-w-0"><Label htmlFor="chat-description" className="field-label">Описание</Label><Textarea id="chat-description" maxLength={4000} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Назначение чата и владелец" className="bg-card" /></div>
      {chat && <>
        <fieldset className="min-w-0"><legend className="field-label">Уровни критичности</legend><div className="flex min-w-0 flex-wrap gap-2">{severities.map((item) => <label key={item} className={`flex min-h-10 cursor-pointer items-center gap-2 rounded-md border px-3 text-[11px] font-medium transition-colors ${severity.includes(item) ? 'border-primary/40 bg-primary/10 text-primary' : 'border-input text-muted-foreground hover:bg-secondary'}`}><input type="checkbox" className="accent-[#8be0aa]" checked={severity.includes(item)} onChange={() => setSeverity((current) => current.includes(item) ? current.filter((value) => value !== item) : [...current, item])} /><Severity level={item} /></label>)}</div>{severity.length === 0 && <p className="mt-2 text-xs text-[#f3a49e]">Выберите хотя бы один уровень.</p>}</fieldset>
        <PostTemplate value={template} change={setTemplate} />
        <CategoryFilterField value={categories} onChange={setCategories} />
        <ProductFilterField value={vendorProducts} onChange={setVendorProducts} />
        <div className="grid min-w-0 gap-5 sm:grid-cols-2"><div className="min-w-0"><Label htmlFor="mode" className="field-label">Режим публикации</Label><select id="mode" value={mode} onChange={(e) => setMode(e.target.value as typeof mode)} className="h-11 w-full min-w-0 rounded-md border border-input bg-card px-3 text-xs"><option value="APPROVAL_REQUIRED">Требуется подтверждение</option><option value="AUTOMATIC">Автоматически</option></select>{mode === 'AUTOMATIC' && <p className="mt-2 text-[11px] leading-5 text-muted-foreground">Автоматически отправляются только записи с официальным CVSS, совпадающим с выбранными уровнями. Без CVSS запись попадёт на модерацию, но не будет отправлена автоматически.</p>}</div><div className="min-w-0"><Label htmlFor="frequency" className="field-label">Интервал, секунд</Label><Input id="frequency" type="number" min={0} max={86400} required value={frequency} onChange={(e) => setFrequency(Number(e.target.value))} className="h-11 bg-card" /></div></div>
        {mode==='AUTOMATIC'&&<div className="space-y-3 rounded-lg border p-4 text-sm">
          <label className="flex items-center gap-2"><input type="checkbox" checked={!!daily} onChange={e=>setDaily(e.target.checked?'09:00':'')}/>Ежедневный дайджест</label>
          {daily&&<label className="flex flex-wrap items-center gap-2 text-xs">Публикации за вчера · часовой пояс MSTI
            <input type="time" className="rounded border bg-background p-2" value={daily} onChange={e=>setDaily(e.target.value)}/></label>}
          <label className="flex items-center gap-2"><input type="checkbox" checked={signals} onChange={e=>setSignals(e.target.checked)}/>Ранние сигналы · поступления и решения без данных отчёта</label>
          <p className="text-xs text-muted-foreground">Эти уведомления действуют для всей очереди, независимо от фильтров продуктов и риска.</p>
          <label className="flex items-center gap-2"><input type="checkbox" checked={edits} onChange={e=>setEdits(e.target.checked)}/>Обновлять отправленные автопосты</label>
          <p className="text-xs text-muted-foreground">Бот исправит исходное сообщение при изменении карточки. Требуется включённая автопубликация. Ручные посты остаются без изменений.</p>
        </div>}
      </>}
    </div>
    {error && <div role="alert" className="mb-4 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-[#f3a49e]">{error}</div>}
    <DialogFooter><Button type="button" variant="outline" onClick={() => onOpenChange(false)}>Отмена</Button><Button type="submit" disabled={busy || (Boolean(chat) && severity.length === 0)}>{busy && <LoaderCircle className="mr-2 h-4 w-4 animate-spin" />}{chat ? 'Сохранить изменения' : 'Добавить чат'}</Button></DialogFooter>
  </form></DialogContent></Dialog>
}
