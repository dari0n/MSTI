'use client'

import { useEffect, useState } from 'react'
import Link from 'next/link'
import { Activity, RefreshCw, AlertTriangle } from 'lucide-react'
import { request } from '@/lib/api'
import { formatDate } from '@/components/StatusBadge'

type Queue = {waiting:number; age:number|null}
type Snapshot = {
  as_of:string
  configured:boolean; quiet:boolean; publishing:boolean; auto:boolean
  queues:{celery:Queue;publications:Queue}|null
  sources:{enabled:number; running:number; errors:number; stalled:number; last_success:string|null}
  delivery:{pending:number;due:number;sending:number;unknown:number;failed:number;sent:number}
  resources:{disk_total:number;disk_free:number;memory:{MemAvailable:number;MemTotal:number}|null
    load:number[]; cpus:number|null; uptime:number}
}

function duration(seconds:number){
  if(seconds<60)return seconds+' с'
  if(seconds<3600)return Math.floor(seconds/60)+' мин'
  return Math.floor(seconds/3600)+' ч '+Math.floor(seconds%3600/60)+' мин'
}
function Meter({label,total,free}:{label:string;total:number;free:number}){
  const used=Math.round(100*(total-free)/total)
  const gb=(value:number)=>(value/2**30).toLocaleString('ru',{maximumFractionDigits:1})
  return <div className="space-y-1">
    <div className="flex flex-wrap justify-between gap-1"><span>{label}</span><b>{used}%</b></div>
    <div className="h-2 overflow-hidden rounded bg-secondary"><div className={used>=90?'h-full bg-amber-500':'h-full bg-primary'} style={{width:used+'%'}}/></div>
    <p className="text-xs text-muted-foreground">Доступно {gb(free)} из {gb(total)} ГиБ</p>
  </div>
}
function Facts({rows}:{rows:Record<string,number|string>}){
  return <dl className="divide-y">{Object.entries(rows).map(([label,value])=>
    <div key={label} className="flex flex-wrap justify-between gap-1 py-2">
      <dt className="text-muted-foreground">{label}</dt><dd className="font-medium">{value}</dd>
    </div>)}</dl>
}

function Report({data:d}:{data:Snapshot}){
  const {resources:r,delivery:p,sources:s,queues:q}=d
  const issues:string[]=[]
  if(!q)issues.push('Нет связи с Redis. Состояние фоновых задач неизвестно.')
  if(r.disk_free/r.disk_total<0.1)issues.push('На диске осталось меньше 10% свободного места.')
  if(s.stalled)issues.push('Сбор длится больше 10 минут. Проверьте историю источников.')
  if(p.unknown)issues.push('Есть отправки без подтверждения Telegram. Проверьте канал перед повтором.')
  const cycle=(queue:Queue|undefined,label:string,threshold:number)=>{
    if(!queue)return 'Нет данных'
    if(queue.age===null || queue.age>threshold)issues.push(label+' — нет свежего подтверждения. Проверьте обработчик и планировщик.')
    return queue.age===null?'Нет отметки':duration(queue.age)+' назад'
  }
  const collection=cycle(q?.celery,'Сбор',120)
  const publication=cycle(q?.publications,'Публикации',60)
  return <>
    <div role="status" className="flex items-start gap-3 rounded-xl border bg-card p-4">
      {issues.length?<AlertTriangle className="mt-1 size-5 shrink-0 text-amber-500"/>:<Activity className="size-5 shrink-0 text-primary"/>}
      <div><h2 className="font-semibold">{issues.length?'Требует внимания':'Фоновые задачи отвечают'}</h2>
        {issues.map(issue=><p className="mt-1" key={issue}>{issue}</p>)}
      </div>
    </div>
    <div className="grid gap-4 xl:grid-cols-2">
      <section className="panel space-y-3 p-4">
        <h2 className="font-semibold">Фоновые задачи</h2>
        <Facts rows={{'API и база данных':'Отвечают','Redis':q?'Доступен':'Нет связи',
          'Последний цикл сбора':collection,'Последний цикл публикаций':publication,
          'Задачи в очереди сбора':q?.celery.waiting??'—','Задачи в очереди публикаций':q?.publications.waiting??'—'}}/>
        <p className="text-xs text-muted-foreground">Учитываются завершённые циклы Celery, включая проверки пустой очереди.</p>
      </section>
      <section className="panel space-y-4 p-4">
        <h2 className="font-semibold">Ресурсы</h2>
        <Meter label="Диск" total={r.disk_total} free={r.disk_free}/>
        {r.memory?<Meter label="Оперативная память" total={r.memory.MemTotal} free={r.memory.MemAvailable}/>:<p>Нет данных о памяти</p>}
        <Facts rows={{'Логические процессоры':r.cpus??'—','Нагрузка за 1, 5 и 15 мин':r.load.map(x=>x.toFixed(2)).join(' · '),'API работает':duration(r.uptime)}}/>
        <p className="text-xs text-muted-foreground">Показатели системы, видимой из API. Средняя нагрузка указана в задачах.</p>
      </section>
      <section className="panel space-y-3 p-4">
        <h2 className="font-semibold">Сбор данных</h2>
        <Facts rows={{'Активные источники':s.enabled,'Идёт сбор':s.running,'Дольше 10 минут':s.stalled,'С ошибками':s.errors,
          'Последний успешный сбор':s.last_success?formatDate(s.last_success):'Нет данных'}}/>
        <Link className="text-primary hover:underline" href="/statistics?module=availability">Доступность источников →</Link>
      </section>
      <section className="panel space-y-3 p-4">
        <h2 className="font-semibold">Telegram</h2>
        <Facts rows={{'Токен бота':d.configured?'Задан':'Не задан','Публикация':d.publishing?'Разрешена':'Отключена',
          'Автопубликация':d.auto?'Включена':'Выключена','Тихие часы':d.quiet?'Действуют':'Не действуют',
          'В очереди / срок наступил':p.pending+' / '+p.due,'Отправляются':p.sending,
          'Отправлено за 24 ч':p.sent,'Ошибки за 24 ч':p.failed,'Без подтверждения':p.unknown}}/>
        <Link className="text-primary hover:underline" href="/chats">История отправок →</Link>
      </section>
    </div>
  </>
}

export default function ServerStatus(){
  const [data,setData]=useState<Snapshot>()
  const [error,setError]=useState(false)
  const [revision,refresh]=useState(0)
  useEffect(()=>{
    let stopped=false
    let timer:ReturnType<typeof setTimeout>
    const controller=new AbortController()
    async function poll(){
      try{
        const next=await request<Snapshot>('/system/status',{cache:'no-store',
          signal:AbortSignal.any([controller.signal,AbortSignal.timeout(10000)])})
        if(!stopped){setData(next);setError(false)}
      } catch {if(!stopped)setError(true)}
      if(!stopped)timer=setTimeout(poll,30000)
    }
    void poll()
    return ()=>{stopped=true;clearTimeout(timer);controller.abort()}
  },[revision])
  return <div className="space-y-4 text-sm tabular-nums [overflow-wrap:anywhere]">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span className="text-muted-foreground">{data?'Снимок · '+formatDate(data.as_of):'Состояние сервера'} · каждые 30 с</span>
      <button className="flex min-h-10 items-center gap-2 rounded-lg border bg-card px-3" onClick={()=>refresh(v=>v+1)}><RefreshCw size={15}/>Обновить</button>
    </div>
    {error && <p role="alert" className="rounded-lg border border-amber-500 p-3">Сервер не ответил.{data?' Показаны устаревшие данные.':''}</p>}
    {data?<div className={'space-y-4 '+(error?'opacity-65':'')}><Report data={data}/></div>:!error&&<p>Проверка…</p>}
  </div>
}
