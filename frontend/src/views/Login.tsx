'use client'

import { useEffect, useState, type FormEvent } from 'react'
import { ArrowRight, KeyRound, LoaderCircle, LockKeyhole, ShieldCheck, UserPlus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { MFAEnrollmentFlow } from '@/components/MFAEnrollmentFlow'
import { api, errorMessage } from '@/lib/api'
import { useAuth } from '@/hooks/useAuth'
import type { MFAEnrollment, RegistrationAvailability } from '@/types'

export default function Login() {
  const { login, register: registerUser, verifyMfa, enrollMfa, logout } = useAuth()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [code, setCode] = useState('')
  const [mfa, setMfa] = useState(false)
  const [registrationMode, setRegistrationMode] = useState(false)
  const [registrationEnabled, setRegistrationEnabled] = useState(false)
  const [enrollment, setEnrollment] = useState<MFAEnrollment | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    api.get<RegistrationAvailability>('/auth/registration')
      .then((result) => { if (active) setRegistrationEnabled(result.enabled) })
      .catch(() => { if (active) setRegistrationEnabled(false) })
    return () => { active = false }
  }, [])

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true); setError('')
    try {
      if (mfa) await verifyMfa(code)
      else {
        if (registrationMode && password !== confirmation) throw new Error('Пароли не совпадают')
        const result = registrationMode
          ? await registerUser(email, password)
          : await login(email, password)
        if (result.mfa_setup_required) setEnrollment(await enrollMfa())
        else if (result.mfa_required) setMfa(true)
      }
    } catch (err) { setError(errorMessage(err)) } finally { setBusy(false) }
  }

  const title = enrollment ? 'Подключите второй фактор' : mfa ? 'Подтвердите вход' : registrationMode ? 'Создание учётной записи' : 'Вход в систему'
  const subtitle = enrollment ? 'Привяжите authenticator по QR-коду и сохраните recovery codes.' : mfa ? 'Введите код из authenticator или recovery code.' : registrationMode ? 'После регистрации потребуется обязательная привязка TOTP.' : 'Используйте email и пароль своей учётной записи.'

  return (
    <main className="grid min-h-dvh bg-background lg:grid-cols-[1.05fr_1fr]">
      <section className="hidden flex-col justify-between border-r border-border bg-[#0d1014] p-12 lg:flex xl:p-16">
        <div className="flex items-center gap-3"><ShieldCheck className="h-8 w-8 text-primary" /><div><div className="font-bold">MailSec</div><div className="text-[10px] tracking-[.2em] text-muted-foreground">INTELLIGENCE</div></div></div>
        <div className="max-w-xl">
          <div className="mb-6 flex h-12 w-12 items-center justify-center rounded-lg border border-border bg-card"><LockKeyhole className="h-5 w-5 text-primary" /></div>
          <h1 className="text-4xl font-semibold leading-tight tracking-[-.045em] xl:text-5xl">Разведка угроз.<br /><span className="text-primary">Под вашим контролем.</span></h1>
          <p className="mt-6 max-w-lg text-base leading-7 text-muted-foreground">Централизованное управление получателями, публикациями и аудитом. Только проверенные чаты, явные разрешения и полная история действий.</p>
        </div>
        <div className="flex gap-6 text-xs text-muted-foreground"><span>MFA по умолчанию</span><span>·</span><span>RBAC</span><span>·</span><span>Journal аудита</span></div>
      </section>
      <section className="flex items-center justify-center px-5 py-10 sm:px-10">
        <div className="w-full max-w-md">
          <div className="mb-10 flex items-center gap-2 lg:hidden"><ShieldCheck className="h-7 w-7 text-primary" /><span className="font-bold">MailSec Intelligence</span></div>
          <div className="mb-8">
            <div className="mb-5 flex h-11 w-11 items-center justify-center rounded-lg border border-border bg-card">{registrationMode && !mfa && !enrollment ? <UserPlus className="h-5 w-5 text-primary" /> : <KeyRound className="h-5 w-5 text-primary" />}</div>
            <h2 className="text-2xl font-semibold tracking-[-.035em]">{title}</h2>
            <p className="mt-2 text-sm text-muted-foreground">{subtitle}</p>
          </div>
          {enrollment ? <MFAEnrollmentFlow initialEnrollment={enrollment} onCancel={() => { void logout().then(() => { setEnrollment(null); setPassword(''); setConfirmation(''); setRegistrationMode(false) }) }} /> : <form onSubmit={submit} className="space-y-5">
            {!mfa ? <>
              <div><Label htmlFor="email" className="field-label">Email</Label><Input id="email" type="email" required autoComplete={registrationMode ? 'email' : 'username'} value={email} onChange={(e) => setEmail(e.target.value)} placeholder={registrationMode ? 'user@company.com' : 'admin@company.com'} className="h-12 bg-card" /></div>
              <div><Label htmlFor="password" className="field-label">Пароль</Label><Input id="password" type="password" required minLength={registrationMode ? 12 : undefined} autoComplete={registrationMode ? 'new-password' : 'current-password'} value={password} onChange={(e) => setPassword(e.target.value)} placeholder={registrationMode ? 'Минимум 12 символов' : 'Введите пароль'} className="h-12 bg-card" /></div>
              {registrationMode && <div><Label htmlFor="password-confirmation" className="field-label">Повторите пароль</Label><Input id="password-confirmation" type="password" required minLength={12} autoComplete="new-password" value={confirmation} onChange={(e) => setConfirmation(e.target.value)} placeholder="Повторите пароль" className="h-12 bg-card" /></div>}
            </> : <div><Label htmlFor="code" className="field-label">Код подтверждения</Label><Input id="code" required autoFocus autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} placeholder="000000" className="mono h-12 bg-card text-lg tracking-[.25em]" /><p className="mt-2 text-xs text-muted-foreground">Recovery code можно ввести вместо шестизначного кода.</p></div>}
            {error && <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-[#f3a49e]">{error}</div>}
            <Button type="submit" disabled={busy} className="h-12 w-full font-semibold">{busy ? <LoaderCircle className="mr-2 h-4 w-4 animate-spin" /> : <>{mfa ? 'Подтвердить' : registrationMode ? 'Зарегистрироваться' : 'Продолжить'}<ArrowRight className="ml-2 h-4 w-4" /></>}</Button>
            {mfa && <button type="button" onClick={() => { setMfa(false); setCode(''); setError('') }} className="min-h-11 w-full cursor-pointer text-sm text-muted-foreground hover:text-foreground">Вернуться к входу</button>}
            {!mfa && registrationEnabled && <button type="button" onClick={() => { setRegistrationMode(!registrationMode); setPassword(''); setConfirmation(''); setError('') }} className="min-h-11 w-full cursor-pointer text-sm text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">{registrationMode ? 'Уже есть учётная запись? Войти' : 'Нет учётной записи? Зарегистрироваться'}</button>}
          </form>}
          <p className="mt-10 text-center text-xs text-muted-foreground">Доступ предоставляется согласно роли пользователя.<br />Действия записываются в журнал аудита.</p>
        </div>
      </section>
    </main>
  )
}
