'use client'

import { useState, type FormEvent } from 'react'
import { LoaderCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description: string
  confirmLabel: string
  destructive?: boolean
  onConfirm: (reason: string) => Promise<void>
}

export function ReasonDialog({ open, onOpenChange, title, description, confirmLabel, destructive, onConfirm }: Props) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError('')
    try { await onConfirm(reason); setReason(''); onOpenChange(false) }
    catch (err) { setError(err instanceof Error ? err.message : 'Ошибка запроса') }
    finally { setBusy(false) }
  }

  return <Dialog open={open} onOpenChange={onOpenChange}><DialogContent className="border-border bg-popover sm:max-w-md">
    <form onSubmit={submit}>
      <DialogHeader><DialogTitle>{title}</DialogTitle><DialogDescription className="text-muted-foreground">{description}</DialogDescription></DialogHeader>
      <div className="py-5"><Label htmlFor="reason" className="field-label">Причина действия</Label><Textarea id="reason" required minLength={3} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Укажите основание для журнала аудита" className="min-h-24 bg-card" /></div>
      {error && <p role="alert" className="mb-4 text-sm text-[#f3a49e]">{error}</p>}
      <DialogFooter><Button type="button" variant="outline" onClick={() => onOpenChange(false)}>Отмена</Button><Button type="submit" disabled={busy} variant={destructive ? 'destructive' : 'default'}>{busy && <LoaderCircle className="mr-2 h-4 w-4 animate-spin" />}{confirmLabel}</Button></DialogFooter>
    </form>
  </DialogContent></Dialog>
}
