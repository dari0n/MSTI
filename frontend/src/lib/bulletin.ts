const clean = (s:string) => s.replace(/\s+/g,' ').trim().replace(/(?:\.{2,}|…)+$/u,'').toLowerCase()

export function bulletinText(item:{
  cve_id?:string|null;advisory_id?:string|null;title?:string;canonical_summary?:string
}){
  const ids=[item.cve_id,item.advisory_id].filter((id):id is string=>!!id)
  function strip(value=''){
    const text=value.trim()
    for(const id of ids){
      if(!text.toLowerCase().startsWith(id.toLowerCase()))continue
      const tail=text.slice(id.length)
      if(!tail || /^\s*[:—–|-]/.test(tail))return tail.replace(/^\s*[:—–|-]\s*/,'')
    }
    return text
  }
  const title=strip(item.title), summary=strip(item.canonical_summary)
  const a=clean(title), b=clean(summary)
  // Some sources synthesize the title by truncating their own description mid-word.
  if(!a || b.startsWith(a))return {heading:'',body:summary}
  if(!b || a.startsWith(b))return {heading:'',body:title}
  return {heading:title,body:summary}
}

export function bulletinLinks(item:{cve_id:string|null;advisory_id:string|null;source_links?:{url:string}[]}) {
  const links=new Map<string,string>()
  if(item.cve_id){
    links.set('CVE.org','https://www.cve.org/CVERecord?id='+encodeURIComponent(item.cve_id))
    links.set('NVD','https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(item.cve_id))
  }
  const id=item.advisory_id
  if(id?.startsWith('GHSA-'))links.set('GitHub Advisory','https://github.com/advisories/'+encodeURIComponent(id))
  if(id?.startsWith('RHSA-'))links.set('Red Hat Advisory','https://access.redhat.com/errata/'+encodeURIComponent(id))
  const existing=new Set(item.source_links?.map(link=>link.url.replace(/\/$/,'')))
  return [...links].filter(([,href])=>!existing.has(href))
}
