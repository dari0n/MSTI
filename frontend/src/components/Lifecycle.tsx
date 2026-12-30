import { useState } from 'react'
import { useReport } from '@/components/statistics/useReport'
import { formatDate } from '@/components/StatusBadge'
import { SourceLinks } from './SourceLinks'
import type { Citation } from '@/lib/references'

type Event = {
  at:string; label:string; source:string; scope:'internal'|'source'
  day?:string|null; link?:Citation|null; links?:Citation[]
}
type Point={date:string;score:number}
const dayLabel=(value:string)=>value.split('-').reverse().join('.')
const percent=(n:number)=>n.toLocaleString('ru-RU',{style:'percent',maximumFractionDigits:4})

function Epss({id}:{id:string}){
  const [revision,retry]=useState(0)
  const result=useReport<Point[]>('/vulnerabilities/'+id+'/context/epss',revision)
  if(!result)return <p role="status">Загрузка EPSS…</p>
  if(result.error)return <p role="alert">Не удалось загрузить EPSS. <button className="text-primary" onClick={()=>retry(n=>n+1)}>Повторить</button></p>
  const points=result.data??[]
  const latest=points.at(-1)
  if(!latest)return <p>Для этой CVE нет данных EPSS.</p>
  const first=points[0]
  const max=Math.max(...points.map(p=>p.score),0.00001)
  return <div className="space-y-2">
    <div className="flex flex-wrap items-baseline gap-2">
      <strong className="text-lg">{percent(latest.score)}</strong>
      <span>на {dayLabel(latest.date)}</span>
      {points.length>1&&<span className="text-muted-foreground">{((latest.score-first.score)*100).toLocaleString('ru-RU',{signDisplay:'exceptZero',maximumFractionDigits:4})} п. п. с {dayLabel(first.date)}</span>}
    </div>
    <div aria-hidden className="flex h-12 items-end gap-0.5">{points.map(p=>
      <div key={p.date} className="min-w-0 flex-1 rounded-t bg-primary/65" title={dayLabel(p.date)+' · '+percent(p.score)}
        style={{height:(100*p.score/max)+'%'}}/>)}</div>
    <p className="text-muted-foreground">Оценка вероятности эксплуатации в ближайшие 30 дней по модели <a className="text-primary underline" href="https://www.first.org/epss/" target="_blank" rel="noreferrer">FIRST EPSS</a>. Высота столбцов относительно максимума за показанный период.</p>
  </div>
}

function Events({items}:{items:Event[]}){
  return <ol className="ml-2 text-sm">{items.map((e,i)=><li key={i} className="relative space-y-1 border-l pb-4 pl-4">
    <span className="absolute -left-1.5 top-1 h-3 w-3 rounded-full bg-primary/65" />
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
      <time dateTime={e.day||e.at}>{e.day?dayLabel(e.day):formatDate(e.at)}</time>
      {e.link?<SourceLinks links={[e.link]} compact/>:<span>{e.source}</span>}
    </div>
    <p className="font-medium">{e.label}</p>
    {e.links?.length?<SourceLinks links={e.links}/>:null}
  </li>)}</ol>
}

function Extended({id,items}:{id:string;items:Event[]}){
  const reply=useReport<Event[]>('/vulnerabilities/'+id+'/context/cve',0)
  const all=[...items,...(reply?.data??[])].sort((a,b)=>Date.parse(b.at)-Date.parse(a.at))
  const kev=items.find(e=>e.source==='CISA_KEV'&&e.label==='Добавлено в CISA KEV')
  const published=reply?.data?.find(e=>e.label==='Публикация CVE')
  const elapsed=published&&kev?.day?(Date.parse(kev.day)-Date.parse(published.at.slice(0,10)))/86400000:null
  return <>
    <Events items={all}/>
    {!reply?<p>Запрос к CVE.org…</p>:!reply.data?.length?<p>Не удалось получить даты CVE.org.</p>:null}
    {elapsed!==null&&elapsed>=0&&<p className="text-xs text-muted-foreground">{elapsed===0?'Публикация CVE и включение в KEV датированы одним днём.':'От публикации CVE до включения в KEV, календарных дней · '+elapsed}</p>}
  </>
}

export function Lifecycle({id,revision}:{id:string;revision:number}){
  const result=useReport<Event[]>('/vulnerabilities/'+id+'/lifecycle',revision)
  const [more,setMore]=useState(false)
  const [show,setShow]=useState(false)
  if (!result?.data) return <p role="status">{result?.error||'Загрузка событий…'}</p>
  const events=result.data.slice().reverse()
  const external=events.filter(e=>e.scope==='source')
  const internal=events.filter(e=>e.scope!=='source')
  const eligible=external.some(e=>['NVD_CVE','CISA_KEV'].includes(e.source))
  return <div className="space-y-3 text-sm">
    {more?<Extended id={id} items={external}/>:external.length?<Events items={external}/>:<p className="text-muted-foreground">Источник пока не указал даты событий.</p>}
    {eligible&&!more&&!external.some(e=>e.source==='CVE_ORG')&&<button className="min-h-10 text-primary" onClick={()=>setMore(true)}>Уточнить даты в CVE.org</button>}
    {eligible&&<div className="space-y-2 rounded-lg border p-3 text-xs">
      {show?<Epss id={id}/>:<button className="min-h-9 text-sm font-medium text-primary" onClick={()=>setShow(true)}>Показать динамику EPSS · FIRST</button>}
    </div>}
    {internal.length>0&&<details className="rounded-lg border p-3">
      <summary className="cursor-pointer py-1 font-medium">История MSTI · {internal.length}</summary>
      <p className="mb-3 mt-1 text-xs text-muted-foreground">Время получения данных и отправки сообщений в этой установке.</p>
      <Events items={internal}/>
    </details>}
  </div>
}
