const labels = new Set(['Продукты','Затронутые версии','Официальный CVSS','Описание источника','Дата публикации','Источники','Рекомендуем'])

export function boldLength(line:string,index:number){
  const colon=line.indexOf(':')
  return index===0?line.length:colon>0&&labels.has(line.slice(0,colon))?colon+1:0
}

export function scheduleQuery(when:string,now=Date.now()){
  if(!when)return ''
  const date=new Date(when)
  if(!(date.getTime()>now))return null
  // Local times in a daylight-saving gap are silently normalized by Date.
  const local=new Date(date.getTime()-date.getTimezoneOffset()*60000)
  if(local.toISOString().slice(0,16)!==when)return null
  return '&scheduled_at='+encodeURIComponent(date.toISOString())
}
