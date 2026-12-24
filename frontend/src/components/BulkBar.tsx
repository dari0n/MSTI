import { useState } from 'react'
import { toast } from 'sonner'
import { api, errorMessage } from '@/lib/api'
import { useAuth } from '@/hooks/useAuth'
import { Button } from '@/components/ui/button'
import type { Vulnerability } from '@/types'

type Item=Vulnerability & {version:number}
export async function copyIds(items:Vulnerability[]) {
  try {
    await navigator.clipboard.writeText(items.map(i=>i.cve_id||i.advisory_id).join('\n'))
    toast.success('Скопировано · '+items.length)
  } catch { toast.error('Браузер не разрешил копирование') }
}

function download(items:Item[]) {
  const rows=items.map(i=>({id:i.cve_id||i.advisory_id,title:i.title,cvss:i.cvss_score,
    tags:i.tags?.map(t=>t.label),sources:i.sources,version:i.version,first_seen_at:i.first_seen_at}))
  const href=URL.createObjectURL(new Blob([JSON.stringify(rows,null,2)],{type:'application/json'}))
  const link=document.createElement('a')
  link.href=href
  link.download='MSTI-'+new Date().toISOString().slice(0,10)+'.json'
  link.click()
  setTimeout(()=>URL.revokeObjectURL(href),1000)
}

export function BulkBar({items,busy,lock,clear,reload}:{items:Item[];busy:boolean;lock:(v:boolean)=>void;clear:()=>void;reload:()=>Promise<void>}) {
  const [label,setLabel]=useState('')
  const [confirm,setConfirm]=useState('')
  const canTag=useAuth().user?.permissions.includes('source:write')
  async function apply(action:string) {
    if(action!=='save'&&confirm!==action){setConfirm(action);return}
    lock(true)
    try {
      const result=await api.post<{changed:number}>('/vulnerabilities/bulk',{
        items:items.map(({id,version})=>({id,version})),action,label:action==='tag'?label:undefined})
      toast.success('Изменено записей · '+result.changed)
      clear()
      await reload()
    } catch(e) { toast.error(errorMessage(e)) }
    finally {lock(false);setConfirm('')}
  }
  return <fieldset disabled={busy} className="sticky top-2 z-20 flex min-w-0 flex-wrap items-center gap-2 rounded-lg border border-primary/40 bg-card p-3 text-xs shadow-md">
    <strong>Выбрано · {items.length}</strong>
    <Button size="sm" variant="outline" onClick={()=>apply('save')}>В избранное</Button>
    <Button size="sm" variant="outline" onClick={()=>apply('unsave')}>{confirm==='unsave'?'Подтвердить снятие':'Убрать из избранного'}</Button>
    <Button size="sm" variant="outline" onClick={()=>copyIds(items)}>Копировать ID</Button>
    <Button size="sm" variant="outline" onClick={()=>download(items)}>Экспорт JSON</Button>
    {canTag&&<>
      <input className="w-36 rounded border bg-background p-2" aria-label="Общий тег для выбранных" placeholder="Тег для команды" value={label} maxLength={120}
        onChange={e=>{setLabel(e.target.value);setConfirm('')}} />
      <Button disabled={!label.trim()} size="sm" variant="outline" onClick={()=>apply('tag')}>{confirm==='tag'?'Подтвердить общий тег':'Добавить тег'}</Button>
    </>}
    <button className="ml-auto text-primary" onClick={clear}>Снять выбор</button>
  </fieldset>
}
