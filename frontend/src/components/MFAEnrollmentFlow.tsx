'use client'

import { useState, type FormEvent } from 'react'
import { Check, Copy, LoaderCircle, ShieldCheck } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useAuth } from '@/hooks/useAuth'
import { errorMessage } from '@/lib/api'
import type { MFAConfirmation, MFAEnrollment } from '@/types'

interface Props {
  initialEnrollment: MFAEnrollment
  onComplete?: () => void
  onCancel?: () => void
}

export function MFAEnrollmentFlow({ initialEnrollment, onComplete, onCancel }: Props) {
  const { confirmMfa, completeMfa } = useAuth()
  const [enrollment] = useState<MFAEnrollment>(initialEnrollment)
  const [confirmation, setConfirmation] = useState<MFAConfirmation | null>(null)
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true); setError('')
    try { setConfirmation(await confirmMfa(code)) }
    catch (err) { setError(errorMessage(err)) }
    finally { setBusy(false) }
  }

  async function copy(value: string, label: string) {
    await navigator.clipboard.writeText(value)
    toast.success(`${label} скопирован`)
  }

  function finish() {
    if (!confirmation) return
    completeMfa(confirmation)
    onComplete?.()
  }

  if (confirmation) return <div className="space-y-5">
    <div className="flex items-start gap-3 rounded-md border border-primary/25 bg-primary/[.05] p-4"><ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-primary" /><div><h3 className="text-sm font-semibold">Второй фактор подключён</h3><p className="mt-1 text-xs leading-5 text-muted-foreground">Сохраните recovery codes в менеджере паролей. Они показываются только сейчас; каждый код можно использовать один раз.</p></div></div>
    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">{confirmation.recovery_codes.map((recovery) => <code key={recovery} className="rounded-md border border-border bg-background px-3 py-2 text-center text-xs tracking-wider">{recovery}</code>)}</div>
    <Button type="button" variant="outline" className="w-full" onClick={() => copy(confirmation.recovery_codes.join('\n'), 'Recovery codes')}><Copy className="mr-2 h-4 w-4" />Скопировать все коды</Button>
    <Button type="button" className="h-11 w-full" onClick={finish}><Check className="mr-2 h-4 w-4" />Я сохранил recovery codes</Button>
  </div>

  return <div className="space-y-5">
    <p className="text-sm leading-6 text-muted-foreground">Отсканируйте QR-код в authenticator, затем введите шестизначный код. После подтверждения будут созданы новые recovery codes.</p>
    {busy && !enrollment ? <div className="flex min-h-52 items-center justify-center"><LoaderCircle className="h-6 w-6 animate-spin text-primary" /></div> : enrollment && <>
      <div className="flex justify-center rounded-lg border border-border bg-white p-4"><QRCodeSVG value={enrollment.otpauth_url} size={184} level="M" marginSize={1} /></div>
      <div><div className="field-label">Ключ для ручного ввода</div><button type="button" onClick={() => copy(enrollment.secret, 'Секрет')} className="mono flex min-h-11 w-full items-center justify-between gap-3 break-all rounded-md border border-border bg-background px-3 py-2 text-left text-xs hover:border-primary/40"><span>{enrollment.secret}</span><Copy className="h-4 w-4 shrink-0 text-muted-foreground" /></button></div>
      <form onSubmit={submit} className="space-y-4"><div><Label htmlFor="enrollment-code" className="field-label">Код из authenticator</Label><Input id="enrollment-code" required autoFocus inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(event) => setCode(event.target.value)} placeholder="000000" className="mono h-12 bg-background text-lg tracking-[.25em]" /></div>
      {error && <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-[#f3a49e]">{error}</div>}
      <Button type="submit" disabled={busy || code.length < 6} className="h-11 w-full">{busy ? <LoaderCircle className="mr-2 h-4 w-4 animate-spin" /> : <ShieldCheck className="mr-2 h-4 w-4" />}Подтвердить привязку</Button></form>
    </>}
    {error && !enrollment && <div role="alert" className="text-sm text-[#f3a49e]">{error}</div>}
    {onCancel && !confirmation && <Button type="button" variant="ghost" className="w-full" onClick={onCancel}>Выйти из аккаунта</Button>}
  </div>
}
