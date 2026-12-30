import { successRate } from '@/lib/reporting'
import { SourceLinks } from '@/components/SourceLinks'
import { useReport } from './useReport'
import { formatDate } from '@/components/StatusBadge'

const labels={STALE:'Задержка',FRESH:'Актуально',DISABLED:'Отключён',NO_SUCCESS:'Нет успехов',CLOCK_SKEW:'Проверьте часы'}
type Source = {id:string;name:string;base_url?:string;type:string;freshness:keyof typeof labels;failed:number;succeeded:number;received:number;created:number;updated:number;duration_ms:number|null;last_success_at:string|null}
export default function Quality({days,revision}:{days:number;revision:number}) {
  const report=useReport<{sources:Source[]}>('/analytics/quality?days='+days,revision)
  if (!report?.data) return <p role="status">{report?.error||'Обновление…'}</p>
  const sources=[...report.data.sources].sort((a,b)=>b.failed-a.failed)
  return <section className="panel space-y-4 p-5 text-sm">
    <h2 className="font-semibold">Качество сбора · последние {days} дней</h2>
    <p className="text-xs text-muted-foreground">Успешность среди завершённых запусков. Объёмы и среднее время рассчитаны по успешным запускам. Статус отражает текущее состояние.</p>
    {!sources.length ? <p>Источники пока не подключены.</p> :
    <div className="quality-grid"><table className="w-full text-left text-xs tabular-nums">
      <thead><tr>{['Источник','Статус','Успешность','Ошибки','Получено','Новые','Изменены','Среднее','Последний успех'].map(h=><th key={h} className="p-3 font-medium text-muted-foreground">{h}</th>)}</tr></thead>
      <tbody>{sources.map(s=>{
        const n=s.succeeded+s.failed
        const percent=n?s.succeeded*100/n:0
        return <tr className="border-t" key={s.id}>
          <th className="p-3">{s.name}{s.base_url && <SourceLinks compact links={[{kind:"Лента",url:s.base_url}]} />}<div className="font-normal text-muted-foreground">{s.type}</div></th>
          <td data-label="Статус" className="p-3">{labels[s.freshness]}</td>
          <td data-label="Успешность" className="p-3">{n?<>{successRate(s.succeeded,n)}<div className="mt-2 h-1 rounded bg-secondary"><div className="h-full rounded bg-primary" style={{width:percent+'%'}} /></div></>:'Нет запусков'}</td>
          <td data-label="Ошибки" className={s.failed?'p-3 text-amber-300':'p-3'}>{s.failed}</td>
          {[s.received,s.created,s.updated].map((v,i)=><td key={i} data-label={['Получено','Новые','Изменены'][i]} className="p-3">{v}</td>)}
          <td data-label="Среднее" className="p-3">{s.duration_ms===null?'—':s.duration_ms+' мс'}</td>
          <td data-label="Последний успех" className="p-3">{s.last_success_at?formatDate(s.last_success_at):'—'}</td>
        </tr>
      })}</tbody>
    </table></div>}
  </section>
}
