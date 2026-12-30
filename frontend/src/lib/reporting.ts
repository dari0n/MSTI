// A rounded percentage must not hide a failure or a single successful check.
export function successRate(ok:number,total:number) {
  if (!total) return 'Нет запусков'
  const percent=Math.round(ok*1000/total)/10
  const label=ok>0 && percent===0 ? '<0,1' :
    ok<total && percent===100 ? '>99,9' : String(percent).replace('.',',')
  return label+'% · '+ok+'/'+total
}

export function chartWindow(width:number, maximum:number, dates:string[], selected:string, anchor?:number) {
  const capacity=Math.max(1,Math.floor((width-108)/Math.max(49,20+String(maximum).length*9)))
  const index=dates.indexOf(selected)
  // Count pages back from the latest date. Only the oldest page may be short.
  const target=Math.min(dates.length,Math.max(1,anchor??(index<0 ? dates.length : index+1)))
  const end=dates.length-Math.floor((dates.length-target)/capacity)*capacity
  const start=Math.max(0,end-capacity)
  return {capacity,start,end,visibleDays:dates.slice(start,end)}
}
