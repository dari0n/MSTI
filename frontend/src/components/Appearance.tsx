import { Check } from 'lucide-react'
import { useWorkspace } from '@/components/Workspace'
import { RiskScore } from '@/components/Risk'
import { styles, riskStyles, defaults } from '@/lib/workspace'

export function Appearance() {
  const {prefs, change}=useWorkspace()
  return <section className="panel space-y-5 p-5 text-sm" aria-label="Оформление">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h2 className="font-semibold">Оформление</h2>
      <button className="text-xs text-primary hover:underline" onClick={()=>change({
        style:defaults.style, riskStyle:defaults.riskStyle, autoTags:defaults.autoTags,
      })}>Сбросить стиль и палитру</button>
    </div>
    <div role="group" aria-label="Стиль интерфейса" className="grid grid-cols-2 gap-3 sm:grid-cols-4">
      {(Object.keys(styles) as (keyof typeof styles)[]).map(id=>
        <button key={id} data-skin={id} aria-pressed={prefs.style===id} onClick={()=>change({style:id})}
          className="skin-sample rounded-lg border bg-background p-2 text-left hover:border-primary aria-pressed:border-primary aria-pressed:ring-1 aria-pressed:ring-primary">
          <span aria-hidden className="flex h-16 gap-2 rounded-md border bg-card p-2">
            <span className="flex w-1/4 flex-col gap-1.5 border-r pr-2">
              <span className="h-2 w-2 rounded-full bg-primary"/>
              <span className="h-1.5 rounded bg-primary/60"/><span className="h-1.5 rounded bg-muted-foreground/30"/>
            </span>
            <span className="flex flex-1 flex-col justify-between">
              <span className="h-1.5 w-1/2 rounded bg-foreground/60"/>
              <span className="flex items-end gap-1">{[40,66,50,100,81,62,90].map((h,i)=>
                <span key={i} style={{height:h*.22}} className="flex-1 rounded-sm bg-primary odd:opacity-50"/>)}</span>
            </span>
          </span>
          <span className="mt-2 flex items-center justify-between px-1 text-xs">{styles[id]}
            {prefs.style===id && <Check size={15} className="text-primary" aria-hidden/>}</span>
        </button>)}
    </div>
    <div className="space-y-3 border-t pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium">Уровень угрозы по CVSS</h3>
        <select aria-label="Вид оценки CVSS" className="rounded border bg-background px-3 py-2 text-xs"
          value={prefs.riskStyle} onChange={e=>change({riskStyle:e.target.value as typeof prefs.riskStyle})}>
          {Object.entries(riskStyles).map(([v,title])=><option key={v} value={v}>{title}</option>)}
        </select>
      </div>
      <div className="grid grid-cols-2 gap-3 rounded-lg bg-background p-3 sm:grid-cols-3 lg:grid-cols-6">
        {[9.8,7.5,5.3,2.1,0,null].map((n,i)=><div key={i} className="space-y-1">
          <RiskScore score={n} expanded />
          <p className="text-[11px] text-muted-foreground">{['9–10','7–8,9','4–6,9','0,1–3,9','0','Нет оценки'][i]}</p>
        </div>)}
      </div>
    </div>
    <label className="flex items-center gap-2"><input type="checkbox" checked={prefs.autoTags}
      onChange={e=>change({autoTags:e.target.checked})}/>Автоматически подбирать цвета тегов</label>
    <p className="text-xs text-muted-foreground">Цвет, заданный вручную, сохраняется при смене стиля и имеет приоритет.</p>
  </section>
}
