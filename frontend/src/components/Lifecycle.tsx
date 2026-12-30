import { useReport } from '@/components/statistics/useReport'
import { formatDate } from '@/components/StatusBadge'

type Event = { at:string; label:string; source:string; gap_seconds:number|null }
function gap(seconds:number) {
  const days=Math.floor(seconds/86400), hours=Math.floor(seconds%86400/3600), minutes=Math.floor(seconds%3600/60)
  return [days && days+' д',hours && hours+' ч',minutes && minutes+' мин'].filter(Boolean).join(' ') || seconds+' с'
}

export function Lifecycle({id,revision}:{id:string;revision:number}) {
  const result=useReport<Event[]>('/vulnerabilities/'+id+'/lifecycle',revision)
  if (!result?.data) return <p role="status">{result?.error||'Загрузка событий…'}</p>
  if(!result.data.length)return <p className="py-3 text-sm text-muted-foreground">Событий пока нет.</p>
  const events = result.data.slice().reverse()
  return <div className="space-y-4 py-3">
    <p className="text-xs leading-5 text-muted-foreground">Сначала последние события. Для изменений указано время получения данных в MSTI.</p>
    <ol className="ml-2 text-sm">{events.map((event,i)=><li key={i} className="relative border-l pb-5 pl-5">
      <span className={'absolute -left-1.5 top-1 h-3 w-3 rounded-full '+(i===0?'bg-primary ring-4 ring-primary/15':'bg-muted-foreground/50')} />
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <time dateTime={event.at}>{formatDate(event.at)}</time>
        <span className="rounded bg-secondary px-2 py-1">{event.source}</span>
        {event.gap_seconds!==null && event.gap_seconds>0 && <span className="ml-auto text-primary">+ {gap(event.gap_seconds)}</span>}
      </div>
      <p className="mt-1 font-semibold">{event.label}</p>
    </li>)}</ol>
  </div>
}
