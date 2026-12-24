import { useEffect, useState } from 'react'
import { api, errorMessage } from '@/lib/api'
import { formatDate } from '@/components/StatusBadge'

const labels = {
  STALE: 'Задержка', DISABLED: 'Отключён', FRESH: 'Актуально',
  NO_SUCCESS: 'Нет успешных запусков', CLOCK_SKEW: 'Проверьте время',
}

type Report = {
  new_cves: number
  new_advisories: number
  until: string
  sources: Array<{
    id: string
    type: string
    freshness: keyof typeof labels
    last_success_at: string | null
    succeeded: number
    failed: number
    status: string
  }>
}

export default function CollectionPanel({ revision }: { revision: number }) {
  const [hours, setHours] = useState(24)
  const [report, setReport] = useState<Report>()
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    async function refresh() {
      try {
        const data = await api.get<Report>('/analytics/collection?hours=' + hours)
        if (active) { setReport(data); setError('') }
      } catch (err) {
        if (active) { setReport(undefined); setError(errorMessage(err)) }
      }
    }
    void refresh()
    return () => { active = false }
  }, [hours, revision])

  return <section className="panel" aria-label="Сбор данных">
    <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
      <div>
        <h2 className="text-sm font-semibold">Сбор данных</h2>
        {report && <p className="mt-1 text-xs text-muted-foreground">
          Впервые в базе · CVE {report.new_cves} · Бюллетени {report.new_advisories} · На {formatDate(report.until)}
        </p>}
      </div>
      <select aria-label="Период отчёта" className="rounded-md border bg-background p-2 text-xs"
        value={hours} onChange={e => { setReport(undefined); setError(''); setHours(Number(e.target.value)) }}>
        <option value={24}>24 часа</option><option value={168}>7 дней</option><option value={720}>30 дней</option>
      </select>
    </div>
    {error ? <p role="alert" className="px-5 pb-4 text-sm text-destructive">{error}</p>
      : !report ? <p className="px-5 pb-4 text-xs">Загрузка…</p>
      : !report.sources.length ? <p className="px-5 pb-4 text-xs">Источники пока не добавлены</p>
      : <div className="overflow-x-auto"><table className="w-full min-w-[640px] text-left text-xs">
        <thead className="border-y border-border text-muted-foreground"><tr>
          {['Источник', 'Данные', 'Последний успех', 'Успешно', 'Ошибки'].map(label =>
            <th key={label} className="px-5 py-3 font-medium">{label}</th>)}
        </tr></thead>
        <tbody className="divide-y divide-border">{report.sources.map(s => <tr key={s.id}>
          <td className="px-5 py-3">{s.type}</td>
          <td className="px-5 py-3">{labels[s.freshness]}{s.status === 'ERROR' && s.freshness !== 'DISABLED' && ' · сбой'}</td>
          <td className="px-5 py-3">{s.last_success_at ? formatDate(s.last_success_at) : '—'}</td>
          <td className="px-5 py-3">{s.succeeded}</td>
          <td className={s.failed ? 'px-5 py-3 text-[#f3a49e]' : 'px-5 py-3'}>{s.failed}</td>
        </tr>)}</tbody>
      </table></div>}
  </section>
}
