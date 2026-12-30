import { successRate } from '@/lib/reporting'
import { SourceLinks } from '@/components/SourceLinks'
import { useReport } from './useReport'
import { formatDate } from '@/components/StatusBadge'

const states={FRESH:'В порядке',ERROR:'Ошибка сбора',STALE:'Задержка',RUNNING:'Идёт сбор',DISABLED:'Отключён',NO_SUCCESS:'Нет успешных проверок',CLOCK_SKEW:'Проверьте часы'}
type Source={id:string;name:string;base_url?:string;state:keyof typeof states;last_success:string|null;next_run:string|null;failures:number;daily:[number,number][]}
type Data={as_of:string;days:string[];sources:Source[]}
export default function Availability({days, revision}:{days:number;revision:number}){
  const report=useReport<Data>('/analytics/availability?days='+days,revision)
  if(!report?.data)return <p role="status">{report?.error||'Проверяем историю запусков…'}</p>
  const data=report.data
  const active=data.sources.filter(s=>s.state!=='DISABLED')
  const good=active.filter(s=>s.state==='FRESH').length
  const issues=active.filter(s=>['STALE','ERROR','CLOCK_SKEW'].includes(s.state)).length
  const pending=active.length-good-issues
  return <section className="panel space-y-4 p-5 text-sm">
    <div className="flex flex-wrap justify-between gap-2"><h2 className="font-semibold">
      {!active.length?'Нет включённых источников':issues?'Требуют внимания · '+issues:pending?'Ожидаем результаты проверок':'Все включённые источники в порядке'}
    </h2><span className="text-xs text-muted-foreground">{formatDate(data.as_of)}</span></div>
    <div className="flex flex-wrap gap-4 text-xs"><b className="text-primary">В порядке · {good}</b>
      <span>Ожидание · {pending}</span><span>Отключено · {data.sources.length-active.length}</span></div>
    <p className="text-xs leading-5 text-muted-foreground">По результатам планового и ручного сбора. Доля успешных запусков за период не измеряет время работы сайта. Дни указаны в UTC.</p>
    <div className="flex flex-wrap gap-4 text-xs"><span>🟩 Без ошибок</span><span>🟨 Часть проверок не прошла</span><span>🟥 Все завершились ошибкой</span><span>⬜ Нет данных</span></div>
    <div className="space-y-4">
      {[...data.sources].sort((a,b)=>Number(['FRESH','DISABLED'].includes(a.state))-Number(['FRESH','DISABLED'].includes(b.state))).map(s=>{
        const ok=s.daily.reduce((sum,[n])=>sum+n,0)
        const total=s.daily.reduce((sum,[a,b])=>sum+a+b,0)
        return <article key={s.id} className="rounded-xl border bg-background/40 p-3 sm:p-4">
          <header className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold">{s.name}</h3>
            <span className={'rounded-md px-2 py-1 text-xs font-medium '+(
              s.state==='ERROR'?'bg-red-400/10 text-red-200':s.state==='FRESH'?'bg-emerald-400/10 text-emerald-200':'bg-secondary'
            )}>{states[s.state]}{s.failures>0&&s.state==='ERROR'?' · подряд '+s.failures:''}</span>
          </header>
          {s.base_url && <SourceLinks compact links={[{kind:'Лента',url:s.base_url}]} />}
          <dl className="source-metrics my-4 grid gap-3 text-xs tabular-nums">
            <div><dt>Успешно</dt><dd>{successRate(ok,total)}</dd></div>
            <div><dt>Последний успех</dt><dd>{s.last_success?formatDate(s.last_success):'—'}</dd></div>
            <div><dt>Следующий запуск</dt><dd>{s.next_run?formatDate(s.next_run):'—'}</dd></div>
          </dl>
          <ol className="source-days grid gap-1 text-center text-xs tabular-nums" aria-label="Успешные запуски по дням">
            {s.daily.map(([a,b],i)=><li key={data.days[i]} className="min-w-0">
              <time className="text-muted-foreground" dateTime={data.days[i]}>{data.days[i].slice(5).split('-').reverse().join('.')}</time>
              <span className={'mt-1 block rounded py-2 '+(b?a?'bg-amber-400/30':'bg-red-400/40':a?'bg-emerald-400/30':'bg-secondary')}
                title={data.days[i]+' · успешно '+a+' · ошибок '+b}>{a+b?a+'/'+(a+b):'—'}</span>
            </li>)}
          </ol>
        </article>
      })}
    </div>
  </section>
}
