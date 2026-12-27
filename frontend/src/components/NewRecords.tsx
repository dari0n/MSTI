import { useState,useEffect } from 'react'
import { api } from '@/lib/api'
import { newLabel } from '@/lib/workspace'

export function NewRecords({since,view,query,tags,blocked,show}:{since:string;view:string;query:string;tags:string[];blocked:boolean;show:()=>void}){
  const [count,setCount]=useState(0)
  useEffect(()=>{
    let live=true,checking=false
    const params=new URLSearchParams({since,view})
    if(query)params.set('q',query)
    tags.forEach(t=>params.append('tag',t))
    async function check(){
      if(!live||checking||document.hidden||document.documentElement.dataset.touring)return
      checking=true
      try {
        const data=await api.get<{count:number}>('/analytics/new-records?'+params)
        if(live)setCount(data.count)
      } catch { /* Retry without interrupting reading. */ }
      finally {checking=false}
    }
    const timer=setInterval(check,15000)
    document.addEventListener('visibilitychange',check)
    return ()=>{live=false;clearInterval(timer);document.removeEventListener('visibilitychange',check)}
  },[since,view,query,tags])
  if(!count)return null
  return <div role="status" className="fixed bottom-5 left-1/2 z-40 w-max max-w-[94vw] -translate-x-1/2 rounded-2xl border border-primary/40 bg-card p-3 text-center text-sm shadow-xl md:left-[32%]">
    <strong>{newLabel(count)}</strong>
    <button className="ml-3 text-primary disabled:opacity-60" disabled={blocked} onClick={show}>{blocked?'Закончите просмотр или выбор':'Показать ↑'}</button>
  </div>
}
