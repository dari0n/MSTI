'use client'

import { useEffect, useState } from 'react'
import { scheduleQuery } from '@/lib/telegram'
import { TelegramPreview } from './TelegramPreview'
import { Send } from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import { api, errorMessage } from '@/lib/api'
import type { Settings } from '@/types'
import { Button } from '@/components/ui/button'

export function AutoPosts() {
  const permissions = useAuth().user?.permissions
  const canRead = permissions?.includes('settings:read')
  const [settings, setSettings] = useState<Settings>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    if (!canRead) return
    let live = true
    api.get<Settings>('/settings').then(data => { if (live) setSettings(data) })
      .catch(err => { if (live) setError(errorMessage(err)) })
    return () => { live = false }
  }, [canRead])
  if (!canRead) return null
  const enabled = !!settings?.values['telegram.auto_first']
  const stopped = settings && !settings.values['telegram.publishing_enabled']
  const missing = settings && !settings.secret_metadata.telegram_bot_token.is_configured
  async function toggle() {
    setBusy(true)
    setError('')
    try {
      setSettings(await api.patch<Settings>('/settings', {
        values: { 'telegram.auto_first': !enabled },
        reason: enabled ? 'Остановка автопубликации новых карточек' : 'Запуск автопубликации новых карточек',
      }))
    } catch (e) { setError(errorMessage(e)) }
    finally { setBusy(false) }
  }
  return <section className="panel space-y-3 p-4">
    <button type="button" role="switch" aria-checked={enabled} aria-label="Автопубликация в Telegram"
      className="flex min-h-16 w-full items-center gap-3 rounded-lg border bg-secondary/40 px-4 py-3 text-left text-sm font-semibold hover:border-primary disabled:opacity-60 aria-checked:border-primary/50 aria-checked:bg-primary/10"
      disabled={!settings || busy || !permissions?.includes('settings:write') || (!enabled && (stopped || missing))}
      onClick={toggle}>
      <Send size={20} className="shrink-0 text-primary" />Автопубликация в Telegram
      <span className="ml-auto text-xs">{busy || !settings ? '…' : enabled ? 'ВКЛ' : 'ВЫКЛ'}</span>
      <span className={'w-12 shrink-0 rounded-full p-1 ' + (enabled ? 'bg-primary' : 'bg-muted-foreground')}>
        <span className={'block h-5 w-5 rounded-full bg-background transition-transform ' + (enabled ? 'translate-x-5' : '')} />
      </span>
    </button>
    <p className="text-xs leading-5 text-muted-foreground">Только при первом появлении записи. Посты уйдут в разрешённые автоматические чаты по их фильтрам. Без оценки CVSS требуется согласование.</p>
    {settings?.values['telegram.quiet_hours']?.enabled&&<p className="text-xs">Тихие часы · {settings.values['telegram.quiet_hours'].start}–{settings.values['telegram.quiet_hours'].end} · {settings.values['system.timezone']}</p>}
    {stopped && <p className="text-xs">Отправка остановлена в настройках Telegram.</p>}
    {missing && <p className="text-xs">Сначала подключите токен Telegram-бота.</p>}
    {error && <p role="alert">{error}</p>}
  </section>
}

type Destination = { id: string; title: string; telegram_id: string; review: boolean; text: string; version: number }
const statuses: Record<string,string> = {
  SENT: 'Пост отправлен', REVIEW: 'Пост на модерации', REJECTED: 'Пост отклонён модератором',
  BLOCKED: 'Отправка заблокирована', PENDING: 'Пост в очереди', SENDING: 'Идёт отправка',
  RETRY_SCHEDULED: 'Назначена повторная попытка', FAILED: 'Не удалось отправить. Проверьте историю доставки.',
}

export function TelegramPost({ id, version }: { id: string; version: number }) {
  const allowed = useAuth().user?.permissions.includes('telegram:write')
  const [options, setOptions] = useState<Destination[]>()
  const [when,setWhen]=useState('')
  const [draft,setDraft] = useState<string>()
  const [selected, setSelected] = useState('')
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState('')
  const [error, setError] = useState('')
  const [attempt, setAttempt] = useState(0)
  const path = '/vulnerabilities/' + id + '/telegram'
  const chat = options?.find(item => item.id === selected)
  useEffect(() => {
    if (!allowed) return
    let live = true
    api.get<Destination[]>(path).then(data => {
      if (!live) return
      if (data.some(item => item.version !== version)) throw new Error('Карточка изменилась. Откройте её заново.')
      setOptions(data)
      setSelected(data.length === 1 ? data[0].id : '')
    }).catch(err => { if (live) setError(errorMessage(err)) })
    return () => { live = false }
  }, [allowed, path, version, attempt])
  if (!allowed) return null
  async function send() {
    if (!chat) return
    setBusy(true)
    setError('')
    try {
      const schedule=scheduleQuery(when)
      if(schedule===null){setError('Выберите корректное время в будущем.');return}
      const result = await api.post<{status:string; duplicate?:boolean}>(path + '?chat_id=' + chat.id + '&version=' + version + '&review_only=' + chat.review + schedule, draft === undefined ? undefined : {draft:chat.text.split('\n')[0]+'\n'+draft})
      if(result.status==='SCHEDULED')setStatus('Запланировано на '+new Date(when).toLocaleString('ru-RU'))
      else setStatus((statuses[result.status] ?? result.status) + (result.duplicate ? ' · повтор не создавался' : ''))
    } catch (e) { setError(errorMessage(e)) }
    finally { setBusy(false) }
  }
  return <section className="space-y-3 border-t pt-4 text-sm">
    <h3 className="flex items-center gap-2 font-semibold"><Send size={15} />Пост в Telegram</h3>
    {!options && !error && <p role="status">Подготовка поста…</p>}
    {(!options?.length && (options || error)) && <Button variant="outline" onClick={() => {
      setError('')
      setOptions(undefined)
      setAttempt(n => n + 1)
    }}>Обновить список чатов</Button>}
    {options?.length === 0 && <p>Нет подходящих чатов. Проверьте глобальную отправку, разрешения чатов и фильтры.</p>}
    {!!options?.length && <select disabled={busy} aria-label="Чат Telegram" className="w-full rounded-md border bg-card p-2"
      value={selected} onChange={e => { setSelected(e.target.value); setWhen(''); setDraft(undefined); setStatus(''); setError('') }}>
      <option value="">Выберите чат Telegram</option>
      {options.map(item => <option key={item.id} value={item.id}>{item.title} · {item.telegram_id}</option>)}
    </select>}
    {chat && <>
      <details>
        <summary className="cursor-pointer text-xs text-primary">Предпросмотр · MarkdownV2</summary>
        <TelegramPreview title={chat.title} text={draft===undefined?chat.text:chat.text.split('\n')[0]+'\n'+draft} time={when.replace('T',' ')}/>
        {!chat.review && <div className="mt-3 space-y-2">
          <label className="text-xs" htmlFor="post-draft">Изменить только этот пост</label>
          <textarea id="post-draft" rows={8} disabled={busy||!!status} className="w-full rounded border bg-card p-3 text-xs" maxLength={3999-chat.text.split('\n')[0].length}
            value={draft ?? chat.text.split('\n').slice(1).join('\n')} onChange={e=>setDraft(e.target.value)} />
          <button type="button" className="text-xs text-primary" disabled={busy||!!status} onClick={()=>setDraft(undefined)}>Вернуть шаблон</button>
        </div>}
        {chat.review && <p className="mt-2 text-xs">Для согласования используется сохранённый текст заявки.</p>}
      </details>
      {!chat.review&&<details className="text-xs">
        <summary className="cursor-pointer text-primary">Отложить публикацию{when?' · '+when.replace('T',' '):''}</summary>
        <label className="mt-2 block">Время устройства · {Intl.DateTimeFormat().resolvedOptions().timeZone}
          <input type="datetime-local" disabled={busy||!!status} className="mt-1 w-full rounded border bg-background p-2" value={when} onChange={e=>setWhen(e.target.value)}/></label>
        <button disabled={busy||!!status} className="mt-2 text-primary" onClick={()=>setWhen('')}>Очистить дату</button>
        <p className="mt-2 text-muted-foreground">Тихие часы могут сдвинуть отправку. Если карточка изменится, пост будет заблокирован.</p>
      </details>}
      <Button className="w-full" disabled={busy || !!status} onClick={send}>
        {busy ? 'Обработка…' : chat.review ? 'На модерацию' : when ? 'Запланировать' : 'Отправить пост'}
      </Button>
    </>}
    {status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
  </section>
}
