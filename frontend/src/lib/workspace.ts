export const titles={entry:'CVE / GHSA',cvss:'CVSS',sources:'Источники',published:'Опубликовано',seen:'Обнаружено',open:'Карточка'}
export type Column=keyof typeof titles
export const widths={entry:390,cvss:105,sources:160,published:170,seen:170,open:138}
export const columnKeys=Object.keys(titles) as Column[]
export type Layout={columns:Column[];off:Column[];widths:Record<Column,number>}
export const baseLayout:Layout={columns:columnKeys,off:[],widths}
export function normalizeLayout(value:Partial<Layout>|null):Layout {
  const columns=[...new Set([...(Array.isArray(value?.columns)?value.columns:[]),...columnKeys])].filter(k=>columnKeys.includes(k))
  const off=columnKeys.filter(k=>k!=='entry'&&Array.isArray(value?.off)&&value.off.includes(k))
  const sizes={...widths}
  for(const key of columnKeys){
    const n=value?.widths?.[key]
    if(typeof n==='number' && Number.isFinite(n))sizes[key]=Math.max(widths[key]-20,Math.min(800,Math.round(n)))
  }
  return {columns,off,widths:sizes}
}
export const colorKey=(s:string)=>s.normalize('NFKC').trim().replace(/^#+/,'').trim().replace(/\s+/gu,' ').toLowerCase()
export function safeColors(value:unknown):Record<string,string>{
  if(!value||typeof value!=='object')return {}
  return Object.fromEntries(Object.entries(value).filter(([k,v])=>k&&k.length<=120&&typeof v==='string'&&/^#[a-f0-9]{6}$/i.test(v)))
}
export function tagStyle(colors:Record<string,string>,tag:string) {
  const key=colorKey(tag)
  if(!Object.hasOwn(colors,key))return undefined
  const hex=colors[key]
  const [r,g,b]=[1,3,5].map(i=>{
    const v=parseInt(hex.slice(i,i+2),16)/255
    return v<=.04045?v/12.92:((v+.055)/1.055)**2.4
  })
  return {backgroundColor:hex,color:r*.2126+g*.7152+b*.0722>.179?'#000':'#fff'}
}
export function newLabel(n:number){
  const few=n%100<11||n%100>14
  if(few&&n%10===1)return 'Появилась '+n+' новая запись'
  return 'Появилось '+n+(few&&n%10>=2&&n%10<=4?' новые записи':' новых записей')
}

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
  colors:Record<string,string>;layout:Layout;notify:boolean
  theme: 'dark'|'light'|'system'; resume:boolean; compact:boolean; size:number
  motion:boolean; keys:boolean; wide:boolean; panel:boolean; summaries:boolean
  bindings:Record<Shortcut,string>; order:Widget[]; hidden:Widget[]
}
export const defaults: Preferences = {
  layout:baseLayout,colors:{},notify:true,
  theme:'dark', resume:true, compact:false, size:50, motion:true, keys:true, wide:false, panel:true, summaries:true,
  bindings:{search:'Slash',next:'KeyJ',previous:'KeyK',open:'KeyO',check:'KeyX',copy:'KeyC',refresh:'KeyR',top:'KeyT'},
  order:Object.keys(widgets) as Widget[], hidden:['quick'],
}
export function readPreferences(raw:string|null):Preferences {
  try {
    const data=JSON.parse(raw||'{}')
    const out={...defaults,layout:normalizeLayout(data.layout),colors:safeColors(data.colors)}
    for(const key of ['notify','resume','compact','motion','keys','wide','panel','summaries'] as const)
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
