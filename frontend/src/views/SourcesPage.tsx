'use client'

import { SourceLinks } from '@/components/SourceLinks'
import { useEffect, useState, type FormEvent } from 'react'
import { Activity, Database, History, LoaderCircle, Pencil, Plus, RefreshCw, Rss, ShieldCheck } from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { SourceDetailsDialog } from '@/components/SourceDetailsDialog'
import { formatDate, StatusBadge } from '@/components/StatusBadge'
import { api, errorMessage } from '@/lib/api'
import type { IntelligenceSource, SyncResult } from '@/types'

const descriptions = {
  CISA_KEV: ['CISA Known Exploited Vulnerabilities', 'Официальный каталог подтверждённо эксплуатируемых CVE.'],
  NVD_CVE: ['NIST NVD CVE API 2.0', 'CVE, официальные CVSS, CWE и конфигурации CPE за последние 7 дней.'],
  OSV: ['OSV vulnerability API', 'Изменения CVE в OSV, пакеты и диапазоны затронутых версий.'],
  CVE_ORG: ['CVE.org CVE Services', 'Новые и обновлённые записи CVE по журналу cvelistV5.'],
  GITHUB_ADVISORIES: ['GitHub Security Advisories', 'Инкрементальный сбор GitHub Advisory Database с курсорной пагинацией, CVSS и affected packages.'],
  RSS_ATOM: ['RSS / Atom security feed', 'Advisories и CVE из RSS/Atom с conditional requests и ограничением доверенных HTTPS-хостов.'],
  RED_HAT_CVE: ['Red Hat Security Data API', 'Последние CVE Red Hat, затронутые выпуски и состояние пакетов.'],
}

const DEFAULT_FEED_URL = 'https://security.access.redhat.com/data/meta/v1/rhsa.rss'

export default function SourcesPage() {
  const { user } = useAuth()
  const canEdit = user?.permissions.includes('source:write')
  const canSync = user?.permissions.includes('source:sync')
  const [sources, setSources] = useState<IntelligenceSource[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [dialog, setDialog] = useState(false)
  const [editing, setEditing] = useState<IntelligenceSource | null>(null)
  const [details, setDetails] = useState<IntelligenceSource | null>(null)
  const [type, setType] = useState<keyof typeof descriptions>('CISA_KEV')
  const [useTor,setUseTor]=useState(false)
  const [name, setName] = useState('')
  const [interval, setInterval] = useState('300')
  const [limit, setLimit] = useState('20')
  const [maxPages, setMaxPages] = useState('3')
  const [lookbackDays, setLookbackDays] = useState('7')
  const [advisoryType, setAdvisoryType] = useState('reviewed')
  const [githubCve, setGithubCve] = useState('')
  const [cveIds, setCveIds] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [githubToken, setGithubToken] = useState('')
  const [feedUrl, setFeedUrl] = useState(DEFAULT_FEED_URL)
  const [allowedHosts, setAllowedHosts] = useState('security.access.redhat.com')
  const [maxEntries, setMaxEntries] = useState('50')
  const [saving, setSaving] = useState(false)
  const [syncing, setSyncing] = useState<string | null>(null)

  const customFeed=type==='RSS_ATOM'&&feedUrl.trim()!==DEFAULT_FEED_URL
  const unconfigured=(editing??sources[0])?.tor_configured===false
  async function load() {
    setLoading(true); setError('')
    try { setSources(await api.get<IntelligenceSource[]>('/sources')) }
    catch (err) { setError(errorMessage(err)) }
    finally { setLoading(false) }
  }
  useEffect(() => { void load() }, [])

  function openCreate() {
    setUseTor(false)
    setEditing(null); setType('CISA_KEV'); setName(''); setInterval('300'); setApiKey(''); setGithubToken('')
    setCveIds(''); setFeedUrl(DEFAULT_FEED_URL); setAllowedHosts('security.access.redhat.com'); setMaxEntries('50'); setDialog(true)
  }
  function openEdit(source: IntelligenceSource) {
    setUseTor(source.config.use_tor===true)
    setEditing(source); setType(source.type); setName(source.name); setInterval(String(source.poll_interval_seconds))
    setLimit(String(source.config.results_per_page || 20)); setCveIds((source.config.cve_ids || []).join(', ')); setApiKey('')
    setMaxPages(String(source.config.max_pages || 3)); setLookbackDays(String(source.config.lookback_days || 7))
    setAdvisoryType(source.config.advisory_type || 'reviewed'); setGithubCve(source.config.cve_id || ''); setGithubToken('')
    setFeedUrl(source.config.feed_url || DEFAULT_FEED_URL); setAllowedHosts((source.config.allowed_hosts || []).join(', '))
    setMaxEntries(String(source.config.max_entries || 50)); setDialog(true)
  }
  async function save(event: FormEvent) {
    event.preventDefault(); setSaving(true)
    try {
      let config: Record<string, unknown> = {}
      if (type === 'NVD_CVE') config = { results_per_page: Number(limit), ...(!useTor && apiKey ? { api_key: apiKey } : {}) }
      if (type === 'OSV' || type === 'CVE_ORG' || type === 'RED_HAT_CVE') config = { cve_ids: cveIds.split(',').map((value) => value.trim().toUpperCase()).filter(Boolean) }
      if (type === 'RSS_ATOM') config = {
        feed_url: feedUrl.trim(), allowed_hosts: allowedHosts.split(',').map((value) => value.trim()).filter(Boolean), max_entries: Number(maxEntries),
      }
      if (type === 'GITHUB_ADVISORIES') config = {
        results_per_page: Number(limit), max_pages: Number(maxPages), lookback_days: Number(lookbackDays),
        advisory_type: advisoryType, cve_id: githubCve.trim().toUpperCase(), ...(!useTor && githubToken ? { token: githubToken } : {}),
      }
      config.use_tor=useTor
      if (editing) await api.patch(`/sources/${editing.id}`, { name, poll_interval_seconds: Number(interval), config })
      else await api.post('/sources', { name, type, poll_interval_seconds: Number(interval), config, enabled: true })
      toast.success(editing ? 'Источник обновлён' : 'Источник добавлен'); setDialog(false); await load()
    } catch (err) { toast.error(errorMessage(err)) }
    finally { setSaving(false) }
  }
  async function sync(source: IntelligenceSource) {
    setSyncing(source.id)
    try {
      const result = await api.post<SyncResult>(`/sources/${source.id}/sync`)
      if (result.status === 'SUCCEEDED') toast.success(`Получено: ${result.items_received}; новых: ${result.items_created}; обновлено: ${result.items_updated}`)
      else toast.error(result.error || 'Синхронизация завершилась ошибкой')
      await load()
    } catch (err) { toast.error(errorMessage(err)) }
    finally { setSyncing(null) }
  }
  async function toggle(source: IntelligenceSource) {
    try { await api.patch(`/sources/${source.id}`, { enabled: !source.enabled }); await load() }
    catch (err) { toast.error(errorMessage(err)) }
  }

  return <div className="space-y-6">
    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"><div className="flex items-center gap-2 text-xs text-muted-foreground"><Database className="h-4 w-4 text-primary" />Настройте расписание или запустите сбор вручную</div>{canEdit && <Button onClick={openCreate}><Plus className="mr-2 h-4 w-4" />Добавить источник</Button>}</div>
    {error && <div role="alert" className="panel border-destructive/40 p-4 text-sm text-[#f3a49e]">{error}<Button size="sm" variant="outline" className="ml-4" onClick={load}>Повторить</Button></div>}
    {loading && sources.length === 0 ? <div className="grid gap-4 lg:grid-cols-3">{[1, 2, 3].map((item) => <Skeleton key={item} className="h-64" />)}</div> : sources.length === 0 ? <section className="panel px-6 py-16 text-center"><Rss className="mx-auto mb-4 h-10 w-10 text-muted-foreground" strokeWidth={1.3} /><h2 className="text-sm font-semibold">Источники ещё не подключены</h2><p className="mx-auto mt-2 max-w-lg text-xs leading-5 text-muted-foreground">Добавьте CISA KEV, NVD, OSV, CVE.org, GitHub Advisories, RSS/Atom или Red Hat. Включённые источники запускаются автоматически по расписанию; повторные записи не создают дубликаты уязвимостей.</p><Button className="mt-5" onClick={openCreate}><Plus className="mr-2 h-4 w-4" />Подключить первый источник</Button></section> : <div className="grid gap-4 xl:grid-cols-3">{sources.map((source) => <section key={source.id} className="panel flex flex-col">
      <div className="flex items-start justify-between gap-3 border-b border-border p-5"><div className="flex min-w-0 items-start gap-3"><div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-primary/10"><ShieldCheck className="h-4 w-4 text-primary" /></div><div className="min-w-0"><h2 className="truncate text-sm font-semibold" title={source.name}>{source.name}</h2><p className="mono mt-1 text-[10px] text-muted-foreground">{source.type}</p><SourceLinks links={[{kind:"Лента",url:source.base_url}]} /></div></div><StatusBadge status={source.health.status} /></div>
      <div className="flex-1 space-y-4 p-5"><p className="min-h-10 text-xs leading-5 text-muted-foreground">{descriptions[source.type][1]}</p>
      {['OSV','CVE_ORG','RED_HAT_CVE'].includes(source.type) && <div className="text-xs font-medium text-primary break-words">{source.config.cve_ids?.length ? `По списку · ${source.config.cve_ids.length} CVE` : 'Автоматический мониторинг'}</div>}
      {source.config.use_tor&&<p className="text-xs font-medium text-primary">Tor · {source.tor_configured?'без прямого подключения':'прокси не настроен'}</p>}<div className="grid grid-cols-2 gap-3 text-xs"><div><div className="text-muted-foreground">Записей</div><div className="mono mt-1 text-lg font-semibold">{source.health.item_count}</div></div><div><div className="text-muted-foreground">Интервал</div><div className="mono mt-1 text-lg font-semibold">{Math.round(source.poll_interval_seconds / 60)} мин</div></div></div><div className="text-xs"><span className="text-muted-foreground">Последний успех: </span>{formatDate(source.health.last_success_at)}</div>{source.health.last_error && <div className="rounded-md border border-destructive/30 bg-destructive/[.05] p-3 text-xs leading-5 text-[#f3a49e]">{source.health.last_error}</div>}</div>
      <div className="flex items-center justify-between gap-2 border-t border-border p-4"><div className="flex items-center gap-2"><button type="button" role="switch" disabled={!canEdit} aria-checked={source.enabled} aria-label={`Автоматический сбор: ${source.name}`} onClick={() => toggle(source)} className={`relative h-6 w-11 shrink-0 rounded-full ${source.enabled ? 'bg-primary' : 'bg-secondary'}`}><span className={`absolute left-1 top-1 h-4 w-4 rounded-full bg-white transition-transform ${source.enabled ? 'translate-x-5' : 'translate-x-0'}`} /></button><span className="text-[11px] text-muted-foreground">{source.enabled ? 'Автосбор' : 'Отключён'}</span></div><div className="flex gap-1"><button type="button" className="table-button" title="Записи и история" onClick={() => setDetails(source)} aria-label={`Записи и история: ${source.name}`}><History className="h-4 w-4" /></button>{canEdit && <button type="button" className="table-button" title="Настроить" onClick={() => openEdit(source)} aria-label={`Настроить: ${source.name}`}><Pencil className="h-4 w-4" /></button>}{canSync && <Button size="sm" variant="outline" disabled={syncing === source.id || !source.enabled} onClick={() => sync(source)}>{syncing === source.id ? <LoaderCircle className="mr-2 h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="mr-2 h-3.5 w-3.5" />}Собрать</Button>}</div></div>
    </section>)}</div>}
    <div className="flex items-center gap-2 text-[11px] text-muted-foreground"><Activity className="h-3.5 w-3.5" />Ошибки сети не скрываются: источник получает статус ERROR, а следующая попытка планируется автоматически.</div>
    <Dialog open={dialog} onOpenChange={setDialog}><DialogContent className="max-h-[90dvh] overflow-y-auto"><DialogHeader><DialogTitle>{editing ? 'Настройки источника' : 'Подключить источник'}</DialogTitle><DialogDescription>{descriptions[type][0]}. {type === 'RSS_ATOM' ? 'Разрешены только HTTPS-хосты из allowlist; redirects и частные адреса запрещены.' : 'Endpoint фиксирован на официальном домене.'}</DialogDescription></DialogHeader><form onSubmit={save} className="space-y-4">
      {!editing && <div><Label htmlFor="source-type" className="field-label">Connector</Label><select id="source-type" value={type} onChange={(event) => { const value = event.target.value as keyof typeof descriptions; setType(value); setName(descriptions[value][0]) }} className="h-11 w-full rounded-md border border-input bg-background px-3 text-sm">{Object.entries(descriptions).map(([value, [label]]) => <option key={value} value={value}>{label}</option>)}</select></div>}
      <div><Label htmlFor="source-name" className="field-label">Название</Label><Input id="source-name" required maxLength={150} value={name} onChange={(event) => setName(event.target.value)} className="h-11" /></div>
      <div className="space-y-2 rounded-lg border p-3 text-sm">
        <label className="flex items-center justify-between gap-3 font-medium">Получать через Tor
          <input role="switch" type="checkbox" className="size-5 accent-primary" checked={useTor} onChange={e=>setUseTor(e.target.checked)}/>
        </label>
        {useTor&&<p className="text-xs leading-5 text-muted-foreground">Только официальные HTTPS-бюллетени. При сбое Tor сбор приостановится до следующей попытки. Ключи API и токены не передаются.</p>}
        {useTor&&customFeed&&<p role="alert" className="text-xs">Для Tor выберите встроенную ленту Red Hat RHSA.</p>}
        {useTor&&unconfigured&&<p role="alert" className="text-xs">На сервере не настроен прокси Tor. См. «Инструкция → Источники».</p>}
      </div>
      <div><Label htmlFor="source-interval" className="field-label">Интервал сбора, секунды</Label><Input id="source-interval" type="number" required min={60} max={604800} value={interval} onChange={(event) => setInterval(event.target.value)} className="h-11" /></div>
      {(type === 'NVD_CVE' || type === 'GITHUB_ADVISORIES') && <div><Label htmlFor="source-limit" className="field-label">Записей на страницу</Label><Input id="source-limit" type="number" min={1} max={100} value={limit} onChange={(event) => setLimit(event.target.value)} className="h-11" /></div>}
      {type === 'NVD_CVE' && !useTor && <div><Label htmlFor="source-api-key" className="field-label">NVD API key (необязательно)</Label><Input id="source-api-key" type="password" autoComplete="off" value={apiKey} onChange={(event) => setApiKey(event.target.value)} placeholder={editing ? 'Оставьте пустым, чтобы сохранить текущий' : 'Хранится только в зашифрованном виде'} className="h-11" /></div>}
      {(type === 'OSV' || type === 'CVE_ORG' || type === 'RED_HAT_CVE') && <div><Label htmlFor="source-cves" className="field-label">Фильтр по CVE (необязательно)</Label>
        <Input id="source-cves" value={cveIds} onChange={(event) => setCveIds(event.target.value)} placeholder="Автоматический мониторинг" className="mono h-11" />
        <p className="mt-1 text-xs text-muted-foreground">Оставьте пустым для автоматического поиска новых и изменённых CVE. Для наблюдения за конкретными CVE укажите до 50 ID через запятую.</p>
        {cveIds.trim() && <button type="button" className="mt-2 text-sm text-primary" onClick={() => setCveIds('')}>Перейти на автоматический сбор</button>}</div>}
      {type === 'RSS_ATOM' && <>
        <div><Label htmlFor="source-feed-url" className="field-label">RSS / Atom URL</Label><Input id="source-feed-url" type="url" required value={feedUrl} onChange={(event) => setFeedUrl(event.target.value)} className="mono h-11" /></div>
        <div><Label htmlFor="source-allowed-hosts" className="field-label">Разрешённые хосты через запятую</Label><Input id="source-allowed-hosts" required value={allowedHosts} onChange={(event) => setAllowedHosts(event.target.value)} className="mono h-11" /><p className="mt-1 text-[11px] text-muted-foreground">Только точное совпадение хоста, HTTPS и порт 443. DNS-проверка отклоняет частные и неглобальные IP.</p></div>
        <div><Label htmlFor="source-max-entries" className="field-label">Максимум записей ленты</Label><Input id="source-max-entries" type="number" required min={1} max={200} value={maxEntries} onChange={(event) => setMaxEntries(event.target.value)} className="h-11" /></div>
      </>}
      {type === 'GITHUB_ADVISORIES' && <>
        <div className="grid grid-cols-2 gap-3"><div><Label htmlFor="source-max-pages" className="field-label">Максимум страниц</Label><Input id="source-max-pages" type="number" min={1} max={10} value={maxPages} onChange={(event) => setMaxPages(event.target.value)} className="h-11" /></div><div><Label htmlFor="source-lookback" className="field-label">Первый сбор, дней</Label><Input id="source-lookback" type="number" min={1} max={90} value={lookbackDays} onChange={(event) => setLookbackDays(event.target.value)} className="h-11" /></div></div>
        <div><Label htmlFor="source-advisory-type" className="field-label">Тип advisories</Label><select id="source-advisory-type" value={advisoryType} onChange={(event) => setAdvisoryType(event.target.value)} className="h-11 w-full rounded-md border border-input bg-background px-3 text-sm"><option value="reviewed">GitHub-reviewed</option><option value="unreviewed">Unreviewed</option><option value="malware">Malware</option></select></div>
        <div><Label htmlFor="source-github-cve" className="field-label">Только CVE ID (необязательно)</Label><Input id="source-github-cve" value={githubCve} onChange={(event) => setGithubCve(event.target.value)} placeholder="Например, CVE-2024-3094" className="mono h-11" /><p className="mt-1 text-[11px] text-muted-foreground">Без фильтра используется инкрементальный checkpoint и курсор продолжения.</p></div>
        {!useTor&&<div><Label htmlFor="source-github-token" className="field-label">GitHub token (необязательно)</Label><Input id="source-github-token" type="password" autoComplete="off" value={githubToken} onChange={(event) => setGithubToken(event.target.value)} placeholder={editing ? 'Оставьте пустым, чтобы сохранить текущий' : 'Повышает rate limit; хранится зашифрованным'} className="h-11" /></div>}
      </>}
      <div className="flex justify-end gap-2"><Button type="button" variant="outline" onClick={() => setDialog(false)}>Отмена</Button><Button type="submit" disabled={saving||(useTor&&(customFeed||unconfigured))}>{saving && <LoaderCircle className="mr-2 h-4 w-4 animate-spin" />}Сохранить</Button></div>
    </form></DialogContent></Dialog>
    {details && <SourceDetailsDialog key={details.id} source={details} onClose={() => setDetails(null)} />}
  </div>
}
