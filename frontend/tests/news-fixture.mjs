export async function mockNews(page) {
  const item={id:'13072cab-b262-49e9-aae9-e73d05e02677',cve_id:'CVE-2099-4567',title:'Mail issue',
    canonical_summary:'Ошибка проверки данных.',version:3,sources:['CISA_KEV'],categories:[],snapshots_count:3,
    cvss_vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',cvss_score:9.8,
    assessments:[{source:'NVD_CVE',role:'Primary',author:'Vendor',score:9.8,version:'3.1'},
      {source:'NVD_CVE',role:'Secondary',author:'Second team',score:5.5,version:'3.1',vector:'x'.repeat(130)}],
    affected_products:[{vendor:'Environment',product:'Platform',conditions:{vulnerable:false},version_ranges:[]},{vendor:'Example',product:'Mail',cpe23:'x'.repeat(190),conditions:{},
      version_ranges:[{id:'x',status:'AFFECTED',version_scheme:'SEMVER',fixed:'2.7.1',introduced:'1.0',exact_versions:[],excluded_versions:[]}]}]}
  const chat={id:'a',title:'Team',enabled:true,settings:{publication_mode:'PRIORITY_CVE'},telegram_chat_id:'-1001'}
  const review={id:'abc',subject:item.cve_id,title:'Изменение оценки уязвимости',chat_title:chat.title,status:'PENDING',
    reason_code:'APPROVAL_REQUIRED',severity:'HIGH',history:[],matched_products:[],created_at:'2026-12-01T08:00:00Z',
    text:item.cve_id+'\n🔵 '+ 'services.example.longComponent/'.repeat(50)+'\nhttps://example.org/advisory'}
  const days=Array.from({length:30},(_,i)=>'2026-12-'+String(i+1).padStart(2,'0'))
  const source={id:'test',name:'Демонстрационный источник бюллетеней безопасности',type:'NVD_CVE',
    base_url:'https://example.org/advisories',freshness:'STALE',failed:1,succeeded:999,received:23000,created:10,updated:65,
    duration_ms:3100,last_success_at:'2026-12-29T09:00:00Z'}
  const writes=[]
  await page.route('**/api/v1/**',route=>{
    const req=route.request(), path=new URL(req.url()).pathname
    if(req.method()!=='GET')writes.push(path)
    const reply=json=>route.fulfill({json})
    if(path.endsWith('/auth/me'))return reply({user:{id:'reader',email:'reader@example.org',roles:['ADMIN'],permissions:[...(new URL(req.frame().url()).pathname==='/server'?['settings:read','audit:read','user:read','dashboard:read']:[]),'vulnerability:read','source:write','source:read','telegram:read','publication:read','moderation:read','moderation:approve']},csrf_token:'test'})
    if(path.endsWith('/system/status'))return reply({
      as_of:'2026-12-30T10:00:00Z',configured:true,quiet:false,publishing:true,auto:true,
      queues:{celery:{waiting:1,age:24},publications:{waiting:0,age:2}},
      resources:{memory:{MemAvailable:3e9,MemTotal:8e9},disk_free:30e9,disk_total:80e9,load:[0.6,0.9,1.1],cpus:4,uptime:9800},
      sources:{enabled:10,running:1,errors:0,stalled:0,last_success:'2026-12-30T09:50:00Z'},
      delivery:{pending:9,due:1,sending:0,unknown:0,failed:0,sent:83}
    })
    if(path.endsWith('/vulnerability-tags'))return reply([{label:'Exchange',count:16},{label:'OWA',count:8}])
    if(path.endsWith('/heatmap'))return reply({days,cells:days.map((day,i)=>({day,band:'critical',count:i+1})),sample:[item.cve_id]})
    if(path.endsWith('/quality'))return reply({sources:[source]})
    if(path.endsWith('/availability'))return reply({days,as_of:'2026-12-30T10:00:00Z',sources:[{...source,state:'ERROR',
      failures:1,last_success:source.last_success_at,next_run:'2026-12-30T11:00:00Z',
      daily:days.map((_,i)=>i===29?[13,1]:[34,0])}]})
    if(path.endsWith('/moderation'))return reply({items:[review],total:1})
    if(path.endsWith('/moderation/abc'))return reply(review)
    if(path.endsWith('/vulnerabilities')){
      const offset=Number(new URL(req.url()).searchParams.get('offset'))
      const items=Array.from({length:3},(_,i)=>i+offset===0 ? item : {
        ...item,id:'other-'+(offset+i),cve_id:'CVE-2099-'+(4567+offset+i),
        title:i===1?'Проверка прав доступа в почтовом клиенте':'Обновление сервера сообщений',
        sources:['NVD'],cvss_score:i===1?7.1:null,cvss_vector:null,
        published_at:'2026-12-28T10:00:00Z',first_seen_at:'2026-12-29T10:00:00Z'
      })
      return reply({items,total:103,limit:50,offset})
    }
    if(path.endsWith('/timeline'))return reply({items:[],version:3})
    if(path.endsWith('/context/cve'))return reply([{at:'2026-12-07T17:00:00Z',label:'Публикация CVE',source:'CVE.org'}])
    if(path.endsWith('/epss'))return reply([{date:'2026-12-27',score:0.2},{date:'2026-12-28',score:0.4}])
    if(path.endsWith('/lifecycle'))return reply([
      {source:'CISA_KEV',scope:'source',label:'Добавлено в CISA KEV',day:'2026-12-07',at:'2026-12-07T00:00:00Z'},
      {source:'Example',scope:'internal',label:'Изменилась оценка CVSS · 5 → 9.8',at:'2026-12-29T01:00:00Z'}
    ])
    if(path.endsWith(item.id))return reply(item)
    if(path.endsWith('/telegram/chats'))return reply({items:[chat],total:1})
    if(path.endsWith('/publications'))return reply([{id:'p',kind:'CVE_HOURLY',status:'PENDING',delivery_key:'x'.repeat(120),
      hourly_preview:'Сводка за час · 1 CVE\n• CVE-2099-1234 · CVSS 6.5',next_attempt_at:'2099-01-01T00:00:00Z'}])
    return reply([])
  })
  return {item,writes}
}
