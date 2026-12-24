export type Reading = { id?:string; label?:string; asOf?:string; tab?:string }
export function readFeed(raw:string|null):Reading {
  try {
    const v=JSON.parse(raw||'{}')
    const asOf=typeof v.asOf==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(v.asOf) && Number.isFinite(Date.parse(v.asOf)) ? v.asOf : undefined
    if(!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(v.id)||typeof v.label!=='string') return {asOf}
    return {id:v.id,label:v.label.slice(0,255),asOf,tab:['life','history'].includes(v.tab)?v.tab:'card'}
  } catch {return {}}
}
