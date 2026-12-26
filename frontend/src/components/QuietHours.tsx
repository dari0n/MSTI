import { useState } from 'react'
import { Moon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { errorMessage } from '@/lib/api'
import type { Settings } from '@/types'

type Hours=Settings['values']['telegram.quiet_hours']

export function QuietHours({values,canWrite,save}:{values:Settings['values'];canWrite:boolean;save:(hours:Hours)=>Promise<void>}) {
  const [hours,setHours]=useState(values['telegram.quiet_hours'])
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const invalid=!hours.start||!hours.end||hours.start===hours.end
  return <fieldset disabled={busy||!canWrite} className="space-y-3 border-t p-5 text-sm">
    <label className="flex items-center gap-2 font-semibold"><Moon size={16}/>Тихие часы
      <input type="checkbox" role="switch" className="ml-auto size-5 accent-primary" checked={hours.enabled}
        onChange={e=>setHours({...hours,enabled:e.target.checked})}/>
    </label>
    <p className="text-xs leading-5 text-muted-foreground">Для всех чатов · {values['system.timezone']}. {hours.enabled?'Публикации и повторы подождут в очереди до конца интервала.':'Ограничений по времени нет.'}</p>
    {hours.enabled&&<div className="flex flex-wrap gap-4">
      {(['start','end'] as const).map(key=><label key={key}>{key==='start'?'С':'До'} <input type="time" value={hours[key]} className="rounded border bg-background p-2" onChange={e=>setHours({...hours,[key]:e.target.value})}/></label>)}
    </div>}
    {invalid&&<p role="alert">Укажите два разных времени.</p>}
    {error&&<p role="alert">{error}</p>}
    {canWrite&&<Button type="button" size="sm" disabled={invalid} onClick={async()=>{
      setBusy(true);setError('')
      try {await save(hours)} catch(e){setError(errorMessage(e))} finally {setBusy(false)}
    }}>Сохранить тихие часы</Button>}
  </fieldset>
}
