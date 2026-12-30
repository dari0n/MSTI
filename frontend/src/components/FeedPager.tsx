import { ArrowLeft, ArrowRight } from 'lucide-react'

type Props = {
  offset:number; limit:number; total:number; locked:boolean
  go:(offset:number)=>void
}

export function FeedPager({offset,limit,total,locked,go}:Props) {
  const page=Math.floor(offset/limit)+1
  const pages=Math.ceil(total/limit)
  return <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2 text-sm">
    <h2 data-tour="feed" className="font-semibold">Лента уязвимостей
      <span aria-live="polite" className="ml-2 inline-block font-normal tabular-nums text-muted-foreground">
        {pages>1 ? (offset+1)+'–'+Math.min(offset+limit,total)+' из ' : ''}{total.toLocaleString('ru-RU')}
      </span>
    </h2>
    {pages>1 && <form key={page} className="flex flex-wrap items-center gap-2 text-xs" onSubmit={e=>{
      e.preventDefault()
      const n=Number(new FormData(e.currentTarget).get('page'))
      if(!locked && Number.isInteger(n) && n>=1 && n<=pages && n!==page)go((n-1)*limit)
    }}>
      <button type="button" className="table-button border" aria-label="Предыдущая страница" disabled={locked||page===1} onClick={()=>go(offset-limit)}><ArrowLeft size={16}/></button>
      <input name="page" type="number" aria-label="Номер страницы" className="h-10 w-20 rounded-md border bg-background px-1 text-center tabular-nums" min={1} max={pages} required defaultValue={page} disabled={locked}/>
      <span>из {pages}</span>
      <button type="submit" disabled={locked} className="min-h-10 px-2 text-primary">Перейти</button>
      <button type="button" className="table-button border" aria-label="Следующая страница" disabled={locked||page===pages} onClick={()=>go(offset+limit)}><ArrowRight size={16}/></button>
    </form>}
  </div>
}
