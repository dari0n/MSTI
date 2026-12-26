import { useState, type ReactNode } from 'react'
import { ArrowUp, ArrowDown, SlidersHorizontal } from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import { useWorkspace } from '@/components/Workspace'
import { defaults, widgets, type Widget } from '@/lib/workspace'
import { Button } from '@/components/ui/button'

export function HomeLayout({blocks}:{blocks:Record<Widget,ReactNode>}) {
  const {prefs,change}=useWorkspace()
  const {user}=useAuth()
  const [editing,setEditing]=useState(false)
  const visible=prefs.order.filter(k=>k!=='auto'||user?.permissions.includes('settings:read'))
  const enabled=visible.filter(k=>!prefs.hidden.includes(k))
  function move(i:number,step:number) {
    const order=[...prefs.order]
    const a=order.indexOf(visible[i]), b=order.indexOf(visible[i+step])
    ;[order[a],order[b]]=[order[b],order[a]]
    change({order})
  }
  return <>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <Button data-tour="home" size="sm" variant="outline" aria-expanded={editing} onClick={()=>setEditing(!editing)}>
        <SlidersHorizontal size={15} className="mr-2" />{editing?'Готово':'Настроить главную'}
      </Button>
      {editing&&<button className="text-xs text-primary" onClick={()=>change({order:defaults.order,hidden:defaults.hidden})}>Вернуть исходный вид</button>}
    </div>
    {editing&&<div className="panel divide-y px-4 text-sm">
      {visible.map((k,i)=><div key={k} className="flex items-center gap-2 py-2">
        <label className="flex flex-1 items-center gap-3"><input type="checkbox" checked={enabled.includes(k)}
          onChange={e=>change({hidden:e.target.checked?prefs.hidden.filter(h=>h!==k):[...prefs.hidden,k]})} />{widgets[k]}</label>
        <button className="table-button" aria-label={widgets[k]+' выше'} disabled={!i} onClick={()=>move(i,-1)}><ArrowUp size={16}/></button>
        <button className="table-button" aria-label={widgets[k]+' ниже'} disabled={i===visible.length-1} onClick={()=>move(i,1)}><ArrowDown size={16}/></button>
      </div>)}
    </div>}
    {enabled.map(k=><div key={k}>{blocks[k]}</div>)}
    {!enabled.length&&<p>Все блоки скрыты. Нажмите «Настроить главную», чтобы вернуть нужные.</p>}
  </>
}
