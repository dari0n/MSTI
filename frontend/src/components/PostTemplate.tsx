import { TelegramPreview } from './TelegramPreview'
import { useRef } from 'react'

const fields = {
  title:['Название','Пример бюллетеня'],
  products:['Продукты','Продукты: Mail Server'],
  versions:['Версии','Затронутые версии: до 2.1'],
  cvss:['CVSS','Официальный CVSS: 8.2'],
  summary:['Описание','Описание источника:\n🔵 Выпущено обновление сервера.'],
  date:['Дата','Дата публикации: 2026-01-01'],
  sources:['Источники','Источники: https://example.org/advisory'],
  advice:['Рекомендация','Рекомендуем:\n🔵 Сверьте версию продукта с бюллетенем поставщика.\n🔵 Проверьте наличие исправлений и временных мер защиты.'],
}
const example:Record<string,string> = {heading:'🚨 HIGH — CVE-20XX-0001',...Object.fromEntries(Object.entries(fields).map(([key,v])=>[key,v[1]]))}
const full=Object.keys(fields).map(k=>'{'+k+'}').join('\n\n')

export function PostTemplate({value,change}:{value:string; change:(value:string)=>void}) {
  const ref=useRef<HTMLTextAreaElement>(null)
  const body=value?value.slice(9).replace(/^\n\n?/,''):full
  function edit(text:string) { change('{heading}\n\n'+text) }
  function insert(key:string) {
    const field=ref.current
    if (!field) return
    const pos=field.selectionStart
    const token='{'+key+'}'
    if (body.length+token.length-(field.selectionEnd-pos)>989) return
    edit(body.slice(0,pos)+token+body.slice(field.selectionEnd))
    field.focus()
    requestAnimationFrame(()=>field.setSelectionRange(pos+token.length,pos+token.length))
  }
  return <details className="rounded-lg border p-3 text-xs">
    <summary className="cursor-pointer text-sm font-semibold">Конструктор постов Telegram</summary>
    <div className="mt-3 space-y-3">
      <p className="leading-5 text-muted-foreground">Шаблон для этого чата. Заголовок с уровнем риска и идентификатором добавляется всегда. Вставляйте поля в позицию курсора, меняйте порядок, добавляйте свой текст и хештеги.</p>
      <div className="flex gap-4 text-primary">
        <button type="button" onClick={()=>change('')}>Стандартный</button>
        <button type="button" onClick={()=>edit('{cvss}\n{products}\n{sources}')}>Короткий</button>
        <button type="button" onClick={()=>edit('{products}\n{versions}\n\n{advice}\n{sources}')}>Для администраторов</button>
        <button type="button" onClick={()=>edit('{title}\n{date}\n{cvss}\n\n{summary}\n{sources}')}>Бюллетень</button>
        <button type="button" onClick={()=>edit('')}>Очистить</button>
      </div>
      <div className="flex flex-wrap gap-1">{Object.entries(fields).map(([k,[name]])=>
        <button type="button" onClick={()=>insert(k)} key={k} className="rounded-md border p-2 hover:bg-accent">+ {name}</button>)}</div>
      <textarea ref={ref} aria-label="Шаблон поста" className="w-full rounded border bg-card p-3 font-mono" rows={7} maxLength={989}
        value={body} onChange={e=>edit(e.target.value)} />
      <p>Пример на условных данных</p>
      <TelegramPreview text=
        {('{heading}\n\n'+body).replace(/\{([^{}]+)\}/g,(token,key)=>Object.hasOwn(example,key)?example[key]:token).replace(/\n{3,}/g,'\n\n')}
      />
    </div>
  </details>
}
