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
    <p className="text-xs leading-5 text-muted-foreground">Режим задаётся в Telegram-чатах. В режиме «CVSS ≥ 7 + сводка» только высокие и критические оценки уходят сразу. Остальные — раз в час.</p>
    {settings?.values['telegram.quiet_hours']?.enabled&&<p className="text-xs">Тихие часы · {settings.values['telegram.quiet_hours'].start}–{settings.values['telegram.quiet_hours'].end} · {settings.values['system.timezone']}</p>}
    {stopped && <p className="text-xs">Отправка остановлена в настройках Telegram.</p>}
    {missing && <p className="text-xs">Сначала подключите токен Telegram-бота.</p>}
    {error && <p role="alert">{error}</p>}
  </section>
}

type Delivery = { status: string; sent_at?: string; message_id?: number }
type Destination = { delivery?: Delivery; id: string; title: string; telegram_id: string; review: boolean; live?: boolean; priority?:boolean; translate_ru?: boolean; text: string; version: number }
const statuses: Record<string,string> = {
  UNKNOWN: 'Результат отправки неизвестен. Проверьте канал. Автоповтор отключён.',
  SENT: 'Пост отправлен', REVIEW: 'Пост на модерации', REJECTED: 'Пост отклонён модератором',
  BLOCKED: 'Отправка заблокирована', PENDING: 'Пост в очереди', SENDING: 'Идёт отправка',
  RETRY_SCHEDULED: 'Назначена повторная попытка', FAILED: 'Не удалось отправить. Проверьте историю доставки.',
}

export function TelegramPost({ id, version }: { id: string; version: number }) {
  const allowed = useAuth().user?.permissions.includes('telegram:write')
  const [options, setOptions] = useState<Destination[]>()
  const [wall,setWall]=useState('night')
  const [original,setOriginal]=useState<string>()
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
      setSelected(prev => data.some(item => item.id === prev) ? prev : data.length === 1 ? data[0].id : '')
    }).catch(err => { if (live) setError(errorMessage(err)) })
    return () => { live = false }
  }, [allowed, path, version, attempt])
  if (!allowed) return null
  const delivery = chat?.delivery
  const channel = chat?.telegram_id.match(/^-100([1-9]\d*)$/)?.[1]
  const heading=chat?.text.split('\n')[0] ?? ''
  const body=draft ?? chat?.text.split('\n').slice(1).join('\n') ?? ''
  const post=heading+'\n'+body
  async function translate(){
    setBusy(true)
    setError('')
    try {
      const result=await api.post<{changed:boolean;text:string}>(path+'/translate',{draft:post})
      if(result.changed) {
        setOriginal(body)
        setDraft(result.text.split('\n').slice(1).join('\n'))
      } else setError('Текст оставлен без изменений. Проверьте наличие английского текста и локальной модели EN → RU.')
    } catch(e){setError(errorMessage(e))}
    finally{setBusy(false)}
  }
  async function send() {
    if (!chat) return
    setBusy(true)
    setError('')
    try {
      const schedule=scheduleQuery(when)
      if(schedule===null){setError('Выберите корректное время в будущем.');return}
      const result = await api.post<{status:string; duplicate?:boolean}>(path + '?chat_id=' + chat.id + '&version=' + version + '&review_only=' + chat.review + schedule, draft === undefined ? undefined : {draft:chat.text.split('\n')[0]+'\n'+draft})
      if(result.status==='SCHEDULED')setStatus('Запланировано на '+new Date(when).toLocaleString('ru-RU'))
      else if (result.duplicate) {
        setStatus(result.status === 'SENT' ? 'Отправлено в Telegram. Повтор не отправлен.' : (statuses[result.status] ?? result.status))
        setAttempt(n => n + 1)
      } else setStatus(statuses[result.status] ?? result.status)
    } catch (e) { setError(errorMessage(e)) }
    finally { setBusy(false) }
  }
  return <section id="post-editor" className="min-w-0 space-y-3 pt-2 text-sm">
    {!options && !error && <p role="status">Подготовка поста…</p>}
    {(!options?.length && (options || error)) && <Button variant="outline" onClick={() => {
      setError('')
      setOptions(undefined)
      setAttempt(n => n + 1)
    }}>Обновить список чатов</Button>}
    {options?.length === 0 && <p>Нет подходящих чатов. Проверьте разрешение на отправку и режим в разделе «Чаты». Для всех карточек выберите «Все новые CVE».</p>}
    {!!options?.length && <select disabled={busy} aria-label="Чат Telegram" className="w-full rounded-md border bg-card p-2"
      value={selected} onChange={e => { setSelected(e.target.value); setOriginal(undefined); setWhen(''); setDraft(undefined); setStatus(''); setError('') }}>
      <option value="">Выберите чат Telegram</option>
      {options.map(item => <option key={item.id} value={item.id}>{item.title} · {item.telegram_id}</option>)}
    </select>}
    {delivery && <div role="status" className="space-y-2 rounded-lg border bg-secondary/40 p-4">
      <p className="font-semibold">{delivery.status === 'SENT' ? 'Отправлено в Telegram' : statuses[delivery.status] ?? delivery.status}
        {delivery.sent_at && ' · ' + new Date(delivery.sent_at).toLocaleString('ru-RU')}
      </p>
      {delivery.status === 'SENT' && channel && delivery.message_id &&
        <a className="inline-block text-primary underline" href={`https://t.me/c/${channel}/${delivery.message_id}`} target="_blank" rel="noopener noreferrer">Проверить пост в Telegram ↗</a>}
      {delivery.status !== 'SENT' && <Button variant="outline" onClick={() => { setError(''); setAttempt(n => n+1) }}>Обновить статус</Button>}
    </div>}
    {chat && !delivery && <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-muted-foreground">{chat.priority?'CVSS ≥ 7 + сводка · ручная отправка сразу':chat.live?'Все новые CVE · напрямую':chat.review?'С подтверждением':'Прямая отправка'}</span>
        <select aria-label="Обои Telegram" className="rounded-lg border bg-card px-3" value={wall} onChange={e=>setWall(e.target.value)}>
          <option value="night">Ночь</option><option value="mint">Мята</option><option value="paper">Бумага</option>
        </select>
      </div>
      <TelegramPreview title={chat.title} text={post} wall={wall} time={when.replace('T',' ')}/>
      {chat.translate_ru && <p className="text-xs text-muted-foreground">При отправке английский текст переводится на русский. Если перевод недоступен, уйдёт оригинал.</p>}
      {!chat.review ? <>
        <div className="flex flex-wrap items-center gap-2">
          {original===undefined?<Button variant="outline" disabled={busy||!!status} onClick={translate}>Перевести на русский</Button>
          :<Button variant="outline" disabled={busy||!!status} onClick={()=>{setDraft(original);setOriginal(undefined)}}>До перевода</Button>}
          <span className="ml-auto text-muted-foreground">{post.length} / 4000</span>
        </div>
        <details>
          <summary className="cursor-pointer font-medium text-primary">Изменить пост</summary>
          <textarea aria-label="Изменить только этот пост" rows={8} disabled={busy||!!status} className="mt-2 w-full rounded-lg border bg-card p-3 text-base" maxLength={3999-heading.length}
            value={body} onChange={e=>setDraft(e.target.value)} />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Начните строку с «🔵 » для цитаты</span>
            <Button variant="ghost" disabled={busy||!!status} onClick={()=>{setDraft(undefined);setOriginal(undefined)}}>Вернуть шаблон</Button>
          </div>
        </details>
      </>:<p>Канал требует согласования. Для прямой отправки смените режим в настройках канала.</p>}
      {!chat.review&&<details className="text-xs">
        <summary className="cursor-pointer text-primary">Отложить публикацию{when?' · '+when.replace('T',' '):''}</summary>
        <label className="mt-2 block">Время устройства · {Intl.DateTimeFormat().resolvedOptions().timeZone}
          <input type="datetime-local" disabled={busy||!!status} className="mt-1 w-full rounded border bg-background p-2" value={when} onChange={e=>setWhen(e.target.value)}/></label>
        <button disabled={busy||!!status} className="mt-2 text-primary" onClick={()=>setWhen('')}>Очистить дату</button>
        <p className="mt-2 text-muted-foreground">Тихие часы могут сдвинуть отправку. Если карточка изменится, пост будет заблокирован.</p>
      </details>}
      {post.length > 4000 && <p role="alert">Сократите пост на {post.length - 4000} символов.</p>}
      <Button className="w-full" disabled={busy || !!status || post.length>4000} onClick={send}>
        {busy ? 'Обработка…' : chat.review ? 'На модерацию' : when ? 'Запланировать' : 'Отправить пост'}
      </Button>
    </>}
    {!delivery && status && <p role="status">{status}</p>}
    {error && <p role="alert">{error}</p>}
  </section>
}
