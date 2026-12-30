'use client'

import { useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { useAuth } from '@/hooks/useAuth'
import Heatmap from './Heatmap'
import Availability from './Availability'
import Quality from './Quality'

const modules = [
  {key:'heatmap',name:'Тепловая карта', component:Heatmap, permission:'vulnerability:read'},
  {key:'quality',name:'Качество источников', component:Quality, permission:'source:read'},
  {key:'availability',name:'Доступность источников',component:Availability,permission:'source:read'},
]

export default function Statistics() {
  const { user } = useAuth()
  const params = useSearchParams()
  const days = [7,14,30].find(n=>String(n)===params.get('days')) ?? 14
  function update(key:string, value:string) {
    const next=new URLSearchParams(window.location.search)
    next.set(key,value)
    if (key==='days') next.delete('cell')
    window.history.replaceState(null,'','/statistics?'+next)
  }
  const [revision, refresh] = useState(0)
  const available = modules.filter(m => user?.permissions.includes(m.permission))
  if (!available.includes(modules[0])) return <p>Нет доступа к статистике уязвимостей.</p>
  const active = available.find(m=>m.key===params.get('module')) ?? modules[0]
  const Panel = active.component
  return <div className="statistics-view space-y-4">
    <div data-tour="reports" className="flex flex-wrap items-center gap-2 text-sm">
      {available.map(m => <button key={m.name} aria-pressed={m === active} onClick={() => update('module',m.key)}
        className="rounded-lg border px-4 py-3 aria-pressed:bg-primary/10 aria-pressed:text-primary">{m.name}</button>)}
      <select aria-label="Период" value={days} onChange={e => update('days',e.target.value)} className="ml-auto rounded-lg border bg-card p-2">
        {[7,14,30].map(n => <option key={n} value={n}>{n} дней</option>)}
      </select>
      <button onClick={() => refresh(r=>r+1)} className="rounded-lg border p-2 hover:bg-accent">Обновить</button>
    </div>
    <Panel days={days} revision={revision} />
  </div>
}
