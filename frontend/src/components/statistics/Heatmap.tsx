import { chartWindow } from '@/lib/reporting'
import { useEffect, useRef, useState } from 'react'
import { useWorkspace } from '@/components/Workspace'
import { chipStyle } from '@/lib/workspace'
import Link from 'next/link'
import { useSearchParams } from 'next/navigation'
import { feedUrl, parseTags } from '@/lib/feed'
import { useReport } from './useReport'

const scale = [
  ['critical','9–10'],['high','7–8.9'],['medium','4–6.9'],['low','0.1–3.9'],['zero','0'],['none','Без CVSS'],
]
type Report = { days:string[]; cells:{day:string; band:string; count:number}[]; sample:string[] }
const minimumBands:Record<string,number>={'9':1,'7':2,'4':3,'0':5,all:6}
const input = 'rounded-lg border bg-card p-2'

export default function Heatmap({days,revision}:{days:number;revision:number}) {
  const panel = useRef<HTMLElement>(null)
  const [width, setWidth] = useState(0)
  const [windowEnd, setWindowEnd] = useState<{days:number;end:number}>()
  useEffect(()=>{
    const observer = new ResizeObserver(([entry])=>setWidth(entry.contentRect.width))
    observer.observe(panel.current!)
    return ()=>observer.disconnect()
  },[])
  const [query, setQuery] = useState('')
  const {prefs}=useWorkspace()
  const url=useSearchParams()
  const tags=parseTags(url.getAll('tag'))
  const range=['0','4','7','9'].find(n=>n===url.get('min')) ?? 'all'
  const raw=url.get('cell') || ''
  const cell=/^\d{4}-\d{2}-\d{2}\/(critical|high|medium|low|zero|none)$/.test(raw) ? raw : ''
  function change(patch: {toggleTag?: string; min?: string; cell?: string; reset?: boolean}) {
    // Next can still be rendering the previous filter when another control fires.
    const next = new URLSearchParams(window.location.search)
    const previousCell = next.get('cell')
    if (!next.has('days')) next.set('days', String(days))
    next.delete('cell')
    if (patch.reset) {
      next.delete('tag')
      next.delete('min')
    }
    if (patch.toggleTag) {
      const current = parseTags(next.getAll('tag'))
      const label = patch.toggleTag
      const updated = current.includes(label) ? current.filter(t => t !== label) : [...current, label]
      next.delete('tag')
      parseTags(updated).forEach(tag => next.append('tag', tag))
    }
    if (patch.min === 'all') next.delete('min')
    else if (patch.min) next.set('min', patch.min)
    if (patch.cell && patch.cell !== previousCell) {
      next.set('cell', patch.cell)
    }
    window.history.replaceState(null, '', '/statistics?' + next)
  }
  const options = useReport<{label:string;count:number}[]>('/vulnerability-tags?q='+encodeURIComponent(query),revision)
  const params = new URLSearchParams({days:String(days),unknown:String(range==='all'),minimum:range==='all'?'0':range})
  tags.forEach(t=>params.append('tag',t))
  if (cell) params.set('cell',cell)
  const result = useReport<Report>('/analytics/heatmap?'+params,revision)
  const data=result?.data
  const counts=new Map(data?.cells.map(c=>[c.day+'/'+c.band,c.count]))
  const max=Math.max(1,...counts.values())
  const total=[...counts.values()].reduce((sum,n)=>sum+n,0)
  const dates=data?.days ?? []
  const {capacity,start,end,visibleDays}=chartWindow(width,max,dates,cell.split('/')[0],windowEnd?.days===days?windowEnd.end:undefined)
  const shortDate=(day:string)=>day.slice(5).split('-').reverse().join('.')
  return <section ref={panel} className="panel min-w-0 space-y-4 p-3 sm:p-5 text-sm">
    <div className="flex flex-wrap items-center gap-3">
      <h2 className="font-semibold">Новые карточки по дням · UTC</h2>
      <select className={input+' ml-auto'} aria-label="Оценка CVSS" value={range} onChange={e=>{change({min:e.target.value})}}>
        <option value="all">Все оценки и без CVSS</option>
        {['0','4','7','9'].map(n=><option key={n} value={n}>CVSS от {n}</option>)}
      </select>
      <button onClick={()=>{change({reset:true});setQuery('');setWindowEnd(undefined)}} className="text-xs text-primary">Сбросить</button>
    </div>
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <input className={input} aria-label="Найти тег" placeholder="Тег или компонент" value={query} onChange={e=>setQuery(e.target.value)} />
      {tags.map(tag=><button style={chipStyle(prefs,tag)} key={tag} className="rounded-lg bg-primary/15 p-2 text-primary" onClick={()=>{change({toggleTag:tag})}}>#{tag} ×</button>)}
      {options?.error && <span role="alert">{options.error}</span>}
      {query && options?.data?.length===0 && <span>Тег не найден</span>}
      {tags.length<8 && options?.data?.filter(t=>!tags.includes(t.label)).slice(0,6).map(t=><button style={chipStyle(prefs,t.label)} key={t.label}
        className="rounded-lg border p-2 hover:bg-accent" onClick={()=>{change({toggleTag:t.label});setQuery('')}}>+ {t.label}</button>)}
    </div>
    <p className="text-xs text-muted-foreground">День первого импорта в MSTI. Отозванные, отклонённые записи и подтверждённые дубликаты исключены. Цвет показывает текущий CVSS. Чем насыщеннее ячейка, тем больше новых записей. Нажмите на число, чтобы открыть список.</p>
    {!data ? <p role="status">{result?.error || 'Обновление…'}</p> : <>
      <div className="flex flex-wrap items-baseline gap-3"><strong className="text-3xl tabular-nums">{total}</strong> за период
        <span className="ml-auto text-xs text-muted-foreground">0</span>
        <span className="h-2 w-24 rounded bg-gradient-to-r from-muted-foreground/10 to-muted-foreground/60" />{max}
      </div>
      {dates.length>capacity && <nav aria-label="Даты тепловой карты" className="flex flex-wrap items-center justify-between gap-2">
        <button className="table-button border" aria-label="Предыдущие дни" disabled={!start}
          onClick={()=>setWindowEnd({days,end:start})}>←</button>
        <span className="text-xs font-medium tabular-nums" aria-live="polite">{shortDate(visibleDays[0])} – {shortDate(visibleDays[visibleDays.length-1])}</span>
        <button className="table-button border" aria-label="Следующие дни" disabled={end===dates.length}
          onClick={()=>setWindowEnd({days,end:end+capacity})}>→</button>
      </nav>}
      <div className="heat-grid">
        <table className="w-full border-separate border-spacing-1 text-center text-xs tabular-nums">
          <thead><tr><th className="text-left">CVSS</th>{visibleDays.map(d=><th key={d} className="pb-2 font-normal text-muted-foreground">{shortDate(d)}</th>)}</tr></thead>
          <tbody>{scale.slice(0,minimumBands[range]).map(([key,label])=><tr data-risk={key} key={key}>
            <th className="sticky left-0 whitespace-nowrap bg-card pr-2 text-left font-medium"><span className="risk-badge">{label}</span></th>
            {visibleDays.map(day=>{
              const id=day+'/'+key, count=counts.get(id)??0
              return <td key={day}><button disabled={!count} aria-label={day+' · '+label+' · '+count}
                aria-pressed={cell===id} onClick={()=>{setWindowEnd(undefined);change({cell:id})}}
                className="heat-cell h-10 w-full min-w-10 rounded-md font-semibold hover:ring-1 aria-pressed:ring-2 aria-pressed:ring-primary disabled:bg-secondary/40 disabled:text-muted-foreground"
                style={count ? {backgroundColor:'color-mix(in srgb, var(--risk) '+(10+33*Math.sqrt(count/max))+'%, hsl(var(--card)))'}:{}}>{count||'·'}</button></td>
            })}
          </tr>)}</tbody>
        </table>
      </div>
      {!total && <p>За этот период совпадений нет. Измените фильтры или период.</p>}
      {cell && visibleDays.includes(cell.split('/')[0]) && counts.has(cell) && <div className="flex flex-wrap items-center gap-3 border-t pt-4 text-xs">
        <span>{cell.split('/')[0]} · показано {data.sample.length} из {counts.get(cell)}</span>
        {data.sample.map(id=><Link key={id} className="text-primary hover:underline" href={feedUrl('all',id,tags)}>{id}</Link>)}
      </div>}
    </>}
  </section>
}
