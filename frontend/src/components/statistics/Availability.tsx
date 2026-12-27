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
    <div className="overflow-auto"><table className="w-full whitespace-nowrap text-left text-xs">
      <thead><tr>{['Источник','Сейчас','Успешно','Последний успех','Следующий запуск',...data.days.map(d=>d.slice(5).split('-').reverse().join('.'))].map(h=><th key={h} className="px-2 py-3 font-medium text-muted-foreground">{h}</th>)}</tr></thead>
      <tbody>{[...data.sources].sort((a,b)=>Number(['FRESH','DISABLED'].includes(a.state))-Number(['FRESH','DISABLED'].includes(b.state))).map(s=>{
        const ok=s.daily.reduce((sum,[n])=>sum+n,0),total=s.daily.reduce((sum,[a,b])=>sum+a+b,0)
        return <tr key={s.id} className="border-t"><th className="sticky left-0 bg-card p-2">{s.name}{s.base_url && <SourceLinks compact links={[{kind:"Лента",url:s.base_url}]} />}</th>
          <td className="p-2">{states[s.state]}{s.failures>0&&s.state==='ERROR'?' · подряд '+s.failures:''}</td>
          <td className="p-2">{total?Math.round(100*ok/total)+'% · '+ok+'/'+total:'—'}</td>
          <td className="p-2">{s.last_success?formatDate(s.last_success):'—'}</td>
          <td className="p-2">{s.next_run?formatDate(s.next_run):'—'}</td>
          {s.daily.map(([a,b],i)=><td key={i} className="p-1"><span className={'block rounded py-2 text-center '+(b?a?'bg-amber-400/30':'bg-red-400/40':a?'bg-emerald-400/30':'bg-secondary')}
            title={data.days[i]+' · успешно '+a+' · ошибок '+b}>{a+b?a+'/'+(a+b):'—'}</span></td>)}
        </tr>
      })}</tbody>
    </table></div>
  </section>
}
