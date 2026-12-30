import { useState } from 'react'
import { ArrowDown, ArrowUp, Columns3 } from 'lucide-react'
import { useWorkspace } from '@/components/Workspace'
import { titles, widths, baseLayout, colorKey, chipStyle, tagStyle, type Column } from '@/lib/workspace'

export function Columns() {
  const {prefs:{layout},change}=useWorkspace()
  const {columns,off}=layout
  function move(index:number,by:number){
    const order=columns.slice()
    order.splice(index+by,0,...order.splice(index,1))
    change({layout:{...layout,columns:order}})
  }
  function toggle(key:Column){
    change({layout:{...layout,off:off.includes(key)?off.filter(k=>k!==key):[...off,key]}})
  }
  return <details className="column-picker min-w-0 max-w-full text-xs">
    <summary data-tour="columns" className="flex w-fit cursor-pointer items-center gap-2 rounded-md border bg-card px-3 py-2"><Columns3 size={15}/>Столбцы</summary>
    <div className="panel mt-2 max-w-2xl divide-y px-3">
      {columns.map((k,i)=><div className="flex flex-wrap items-center gap-2 py-2" key={k}>
        <label className="flex flex-1 items-center gap-2"><input type="checkbox" disabled={k==='entry'} checked={!off.includes(k)} onChange={()=>toggle(k)} />{titles[k]}</label>
        <input aria-label={'Ширина '+titles[k]} type="range" min={widths[k]-20} max={800} step="1" className="w-24 sm:w-44" value={layout.widths[k]}
          onChange={e=>change({layout:{...layout,widths:{...layout.widths,[k]:Number(e.target.value)}}})}/>
        <span className="w-12 tabular-nums">{layout.widths[k]} px</span>
        <button className="table-button" aria-label={titles[k]+' левее'} disabled={!i} onClick={()=>move(i,-1)}><ArrowUp size={15}/></button>
        <button className="table-button" aria-label={titles[k]+' правее'} disabled={i===columns.length-1} onClick={()=>move(i,1)}><ArrowDown size={15}/></button>
      </div>)}
      <button className="py-3 text-primary" onClick={()=>change({layout:baseLayout})}>Сбросить столбцы</button>
    </div>
  </details>
}

export function TagColors(){
  const {prefs,change}=useWorkspace()
  const {colors}=prefs
  const [name,setName]=useState('')
  const [hex,setHex]=useState('#85dab1')
  const key=colorKey(name)
  return <section className="panel space-y-3 p-5 text-sm">
    <h2 className="font-semibold">Цвета тегов</h2>
    <p className="text-xs text-muted-foreground">Выберите тег или введите своё название. Крестик рядом с сохранённым цветом возвращает исходный вид.</p>
    <div className="flex flex-wrap gap-2">{['Exchange','OWA','SMTP','IMAP','POP3','Postfix','Zimbra'].map(tag=>
      <button key={tag} type="button" className="tag-choice rounded-md bg-primary/10 px-2 py-1 text-xs text-primary"
        style={chipStyle(prefs,tag)} aria-pressed={key===colorKey(tag)}
        onClick={()=>{setName(tag);setHex(colors[colorKey(tag)]??'#85dab1')}}>#{tag}</button>)}</div>
    <form className="flex flex-wrap items-center gap-3" onSubmit={e=>{e.preventDefault();if(key)change({colors:{...colors,[key]:hex}})}}>
      <input aria-label="Название тега" placeholder="Exchange, OWA или SMTP" className="rounded border bg-background p-2" maxLength={120} value={name} onChange={e=>setName(e.target.value)}/>
      <input aria-label="Цвет тега" type="color" value={hex} onChange={e=>setHex(e.target.value)} />
      <span className="rounded-md px-2 py-1" style={tagStyle({[key]:hex},name)}>#{name||'Пример'}</span>
      <button disabled={!key} className="rounded border px-3 py-2 disabled:opacity-50">Сохранить цвет</button>
    </form>
    <div className="flex flex-wrap gap-3">{Object.keys(colors).map(k=><div key={k} className="flex items-center gap-1">
      <button className="break-all rounded px-2 py-1" style={tagStyle(colors,k)} onClick={()=>{setName(k);setHex(colors[k])}}>#{k}</button>
      <button className="p-1" aria-label={'Сбросить цвет '+k} onClick={()=>{const next={...colors};delete next[k];change({colors:next})}}>×</button>
    </div>)}</div>
  </section>
}
