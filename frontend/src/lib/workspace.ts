export const shortcuts = {
  search: 'Поиск в ленте', next: 'Следующая запись', previous: 'Предыдущая запись',
  open: 'Открыть выбранную', check: 'Выделить для группы', copy: 'Копировать идентификатор',
  refresh: 'Обновить ленту', top: 'К новым записям',
}
export const widgets = {
  auto: 'Автопубликация', stats: 'Ключевые показатели', sources: 'Сбор данных',
  posts: 'Последние публикации', quick: 'Быстрые ссылки',
}
export type Widget = keyof typeof widgets
export type Shortcut = keyof typeof shortcuts
export type Preferences = {
  theme: 'dark'|'light'|'system'; resume:boolean; compact:boolean; size:number
  motion:boolean; keys:boolean; wide:boolean; panel:boolean; summaries:boolean
  bindings:Record<Shortcut,string>; order:Widget[]; hidden:Widget[]
}
export const defaults: Preferences = {
  theme:'dark', resume:true, compact:false, size:50, motion:true, keys:true, wide:false, panel:true, summaries:true,
  bindings:{search:'Slash',next:'KeyJ',previous:'KeyK',open:'KeyO',check:'KeyX',copy:'KeyC',refresh:'KeyR',top:'KeyT'},
  order:Object.keys(widgets) as Widget[], hidden:['quick'],
}
export function readPreferences(raw:string|null):Preferences {
  try {
    const data=JSON.parse(raw||'{}')
    const out={...defaults}
    for(const key of ['resume','compact','motion','keys','wide','panel','summaries'] as const)
      if(typeof data[key]==='boolean') out[key]=data[key]
    if(['dark','light','system'].includes(data.theme)) out.theme=data.theme
    if([25,50,100].includes(data.size)) out.size=data.size
    if(Array.isArray(data.order)) out.order=[...new Set<Widget>([...data.order,...defaults.order])].filter(k=>defaults.order.includes(k))
    if(Array.isArray(data.hidden)) out.hidden=defaults.order.filter(k=>data.hidden.includes(k))
    const codes=Object.keys(shortcuts).map(k=>data.bindings?.[k])
    if(codes.every(c=>typeof c==='string' && /^(Key[A-Z]|Slash)$/.test(c)) && new Set(codes).size===codes.length)
      out.bindings=data.bindings
    return out
  } catch { return defaults }
}

export function restoreUrl(url:string, routes:string[]) {
  try {
    if(!url.startsWith('/')||url.startsWith('//')||url.includes('\\')) return '/'
    const parsed=new URL(url,'https://local.invalid')
    if(parsed.origin!=='https://local.invalid'||!routes.includes(parsed.pathname)) return '/'
    const params=new URLSearchParams()
    const allowed=parsed.pathname==='/vulnerabilities'?['tag','q','view']:parsed.pathname==='/statistics'?['tag','cell','module','days','min']:[]
    parsed.searchParams.forEach((v,k)=>{if(allowed.includes(k)) params.append(k,v)})
    return parsed.pathname+(params.size?'?'+params:'')
  } catch { return '/' }
}
