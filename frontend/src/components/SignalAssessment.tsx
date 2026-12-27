import Link from 'next/link'
import { useState } from 'react'
import { decisions, type Decision } from '@/lib/signals'
import { Button } from '@/components/ui/button'
import { formatDate } from '@/components/StatusBadge'

export type Assessment = {
  revision: number
  decision: Decision
  first_import?: string | null
  imported: string
  fixes?: Record<string, {product: string; fixed: string | null}[]>
  suggestions?: {id: string; products: string[]; versions: string[]; terms: string[]}[]
}

export function DecisionOptions() {
  return Object.entries(decisions).map(([id,[label]]) => <option value={id} key={id}>{label}</option>)
}

export function DecisionBadge({value}: {value: Decision}) {
  const [label, color] = decisions[value]
  return <span className={'mr-2 inline-block rounded-md px-2 py-1 text-xs font-medium ' + color}>{label}</span>
}

export function SignalAssessment({item, busy, save}: {
  item: Assessment; busy: boolean; save: (value: Decision) => void
}) {
  const [value,setValue] = useState(item.decision)
  return <section className="space-y-3 rounded-lg border bg-secondary/20 p-3">
    <div className="flex flex-wrap items-center gap-3">
      <label className="flex flex-wrap items-center gap-2">Решение аналитика
        <select className="max-w-full rounded border bg-background p-2" value={value}
          onChange={event => setValue(event.target.value as Decision)}>
          <DecisionOptions />
        </select>
      </label>
      <Button size="sm" disabled={busy || value === item.decision} onClick={() => save(value)}>Сохранить решение</Button>
    </div>
    <p className="text-muted-foreground">Первый импорт · {item.first_import ? formatDate(item.first_import) : 'нет данных'} · Текущая версия · {formatDate(item.imported)}</p>
    {!!item.suggestions?.length && <div className="space-y-2 border-t pt-3">
      <h4 className="font-semibold">Похожие карточки для проверки</h4>
      <p>Совпадения в тексте. Связь с CVE пока не установлена.</p>
      {item.suggestions.map(candidate => <div key={candidate.id}>
        <Link prefetch={false} className="font-mono text-primary hover:underline" href={'/vulnerabilities?q='+encodeURIComponent(candidate.id)}>{candidate.id}</Link>
        {' · ' + [...candidate.products,...candidate.versions,...candidate.terms].join(' · ')}
      </div>)}
    </div>}
  </section>
}
