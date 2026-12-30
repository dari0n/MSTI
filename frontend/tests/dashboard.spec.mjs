import { test, expect } from '@playwright/test'

const base = process.env.TEST_WEB_URL || 'http://127.0.0.1:3100'
if (process.env.TEST_CHROME) test.use({ launchOptions: { executablePath: process.env.TEST_CHROME } })

test.beforeEach(async({page})=>{
  await page.addInitScript(()=>{
    for(const id of ['test@example.org','read@example.org','reader@example.org','reader'])
      localStorage.setItem('msti.9.'+encodeURIComponent(id)+'.welcome','done')
  })
})

test('expired session redirects to login', async ({ page }) => {
  await page.route('**/api/v1/**', route => route.fulfill({status: 401, json: {}}))
  await page.goto(base)
  await expect(page).toHaveURL(/\/login\?next=%2F/i)
})

test('collection windows and recovery after a failed request', async ({ page }) => {
  let fail = false
  await page.route('**/api/v1/**', route => {
    const url = new URL(route.request().url())
    if (url.pathname.endsWith('/auth/me')) return route.fulfill({ json: {
      user: { email: 'test@example.org', roles: ['ADMIN'], permissions: ['dashboard:read', 'source:read', 'vulnerability:read'] },
      csrf_token: 'test-only',
    } })
    if (url.pathname.endsWith('/dashboard/summary')) return route.fulfill({json:{publications_sent:123}})
    if (fail && url.pathname.endsWith('/publications')) return route.fulfill({status:503,json:{detail:'Ошибка истории'}})
    if (url.pathname.endsWith('/analytics/collection')) {
      if (fail) return route.fulfill({status: 503, json: { detail: 'Нет связи' }})
      return route.fulfill({json: {
        until: '2026-12-01T00:00:00Z',
        new_cves: Number(url.searchParams.get('hours')), new_advisories: 2,
        sources: [{id:'one',type:'CISA_KEV',freshness:'STALE',status:'ERROR',succeeded:2,failed:1}],
      }})
    }
    return route.fulfill({ json: url.pathname.endsWith('/publications') ? [] : {} })
  })
  await page.goto(base)
  const panel = page.getByRole('region', {name:'Сбор данных'})
  await expect(panel).toContainText('CVE 24 ')
  await expect(panel).toContainText('Задержка · сбой')
  for (const value of ['168','720']) {
    await panel.getByRole('combobox').selectOption(value)
    await expect(panel).toContainText('CVE ' + value + ' ')
  }
  fail = true
  await page.getByRole('button', {name:'Обновить', exact:true}).click()
  await expect(panel.getByRole('alert')).toHaveText('Нет связи')
  await expect(page.getByText('Последние публикации')).toBeVisible()
  await expect(page.getByText('Публикации · Ошибка истории')).toBeVisible()
  await expect(page.getByRole('region',{name:'Ключевые показатели'})).toContainText('123')
  fail = false
  await page.getByRole('button', {name:'Обновить', exact:true}).click()
  await expect(panel).toContainText('CVE 720 ')
})

test('reader navigation, CVE search and contextual help', async ({ page }) => {
  await page.route('**/api/v1/**', route => {
    const url = new URL(route.request().url())
    if (url.pathname.endsWith('/auth/me')) return route.fulfill({json: {
      user: {email:'read@example.org', roles:['READ_ONLY'], permissions:['source:read', 'vulnerability:read']},
      csrf_token:'fixture',
    }})
    if (url.pathname.endsWith('/vulnerabilities')) return route.fulfill({json: {
      items:[], total:0, limit:50, offset:0,
    }})
    return route.fulfill({json:[]})
  })
  await page.goto(base + '/sources')
  await expect(page.getByRole('heading', {name:'Источники', exact:true})).toBeVisible()
  await expect(page.getByRole('button', {name:'Добавить источник'})).toHaveCount(0)
  await expect(page.getByRole('link', {name:'Отчёты STIX'})).toHaveCount(0)
  await page.keyboard.press('Control+k')
  const field = page.getByLabel('Раздел или CVE', {exact:true})
  await field.fill('CVE-2024-3094')
  const loaded = page.waitForRequest(req => req.url().includes('/api/v1/vulnerabilities?') &&
    new URL(req.url()).searchParams.get('q') === 'CVE-2024-3094')
  await field.press('Enter')
  await loaded
  await expect(page.getByLabel('Поиск уязвимостей')).toHaveValue('CVE-2024-3094')
  await page.getByLabel('Помощь по разделу').click()
  await expect(page).toHaveURL(/help#vulnerabilities$/)
  await page.getByLabel('Поиск по инструкции').fill('CVE-2024-3094')
  await expect(page.locator('article')).toHaveCount(1)
  await page.setViewportSize({width:375,height:740})
  await page.getByLabel('Открыть меню').click()
  await expect(page.getByRole('dialog').getByRole('link', {name:'Источники'})).toBeVisible()
  await page.keyboard.press('Escape')
  await page.goto(base + '/stix')
  await expect(page.getByRole('heading', {name:'Раздел недоступен'})).toBeVisible()
  await expect(page.locator('input[type=file]')).toHaveCount(0)
})

test('open favorite history and inspect same-source CVSS changes', async ({ page }) => {
  const item = { id: 'v1', cve_id: 'CVE-2024-3094', title: 'Test bulletin', favorite: true, changed: true,
    sources: ['NVD_CVE'], categories: [], affected_products: [], snapshots_count: 2, cvss_score: 8.2 }
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname
    if (path.endsWith('/auth/me')) return route.fulfill({ json: {
      user: { email: 'test@example.org', roles: ['READ_ONLY'], permissions: ['vulnerability:read'] },
      csrf_token: 'fixture',
    } })
    if (path.endsWith('/lifecycle'))return route.fulfill({json:[]})
    if (path.endsWith('/timeline')) return route.fulfill({ json: {
      version: 3, seen_version: 2, more: false, items: [{
        id: 's1', source: 'NVD_CVE', external_id: item.cve_id, at: '2026-01-01T10:00:00Z',
        first: false, unseen: true, changes: [{ field: 'score', removed: ['5.0'], added: ['8.2'] }],
      }],
    } })
    return route.fulfill({ json: path.endsWith('/v1/vulnerabilities') ? { items: [item], total: 1, limit: 50, offset: 0 } : item })
  })
  await page.goto(base + '/vulnerabilities?view=changed')
  await page.getByRole('button', { name: 'Что изменилось?' }).click()
  const history = page.getByRole('region', { name: 'История изменений' })
  await expect(history).toContainText('После проверки')
  await history.getByRole('button', { name: /Сравнить версии/ }).click()
  await expect(history).toContainText('− Убрано')
  await expect(history).toContainText('+ Добавлено')
  await page.locator('#bulletin-card').scrollIntoViewIfNeeded()
  await expect(history).toBeVisible()
  await expect(page.locator('#bulletin-card')).toBeInViewport()
})

test('statistics keeps filters across modules and links to matches', async ({ page }) => {
  await page.route('**/api/v1/**',route=>{
    const url=new URL(route.request().url())
    if(url.pathname.endsWith('/auth/me')) return route.fulfill({json:{
      user:{email:'reader@example.org',roles:['READ_ONLY'],permissions:['source:read','vulnerability:read']},csrf_token:'fixture',
    }})
    if(url.pathname.endsWith('/quality')) return route.fulfill({json:{sources:[]}})
    if(url.pathname.endsWith('/heatmap')) return route.fulfill({json:{
      days:['2026-12-01'],cells:[{day:'2026-12-01',band:'critical',count:1}],
      sample:url.searchParams.get('cell')?['CVE-2026-0001']:[],
    }})
    return route.fulfill({json:[{label:'OWA',count:1}]})
  })
  await page.goto(base+'/statistics')
  await page.getByRole('button',{name:'+ OWA'}).click()
  await page.getByLabel('Оценка CVSS').selectOption('9')
  await page.getByRole('button',{name:'2026-12-01 · 9–10 · 1'}).click()
  await page.getByRole('button',{name:'Качество источников'}).click()
  await expect(page.getByText('Источники пока не подключены.')).toBeVisible()
  await page.getByRole('button',{name:'Тепловая карта'}).click()
  await expect(page.getByLabel('Оценка CVSS')).toHaveValue('9')
  await expect(page.getByRole('link',{name:'CVE-2026-0001'})).toHaveAttribute('href','/vulnerabilities?q=CVE-2026-0001&tag=OWA')
})

test('fresh records precede saved row and resume can be switched off',async ({page})=>{
  const old={id:'13072cab-b262-49e9-aae9-e73d05e02691',cve_id:'CVE-2024-3001',title:'Mail',version:1,sources:['NVD_CVE'],affected_products:[],categories:[],snapshots_count:1}
  const fresh={...old,id:'13072cab-b262-49e9-aae9-e73d05e02692',cve_id:'CVE-2024-3002'}
  await page.route('**/api/v1/**',route=>{
    const url=new URL(route.request().url())
    if(url.pathname.endsWith('/auth/me'))return route.fulfill({json:{user:{id:'reader',email:'reader@example.org',roles:['READ_ONLY'],permissions:['vulnerability:read']},csrf_token:'test'}})
    if(url.pathname.endsWith('/vulnerabilities')) {
      const resume=url.searchParams.get('anchor')===old.id
      return route.fulfill({json:{items:resume?[fresh,old]:[old],position:resume?1:null,total:resume?2:1,limit:50,offset:0,as_of:'2026-01-01T00:00:00Z',new_count:resume?1:0}})
    }
    if(url.pathname.endsWith('/timeline'))return route.fulfill({json:{items:[],version:1}})
    if(url.pathname.endsWith(old.id))return route.fulfill({json:old})
    return route.fulfill({json:[]})
  })
  await page.goto(base+'/vulnerabilities')
  await page.getByRole('button',{name:old.cve_id,exact:true}).click()
  await expect(page.locator('.feed-panel')).toBeVisible()
  await page.keyboard.press('Escape')
  await page.reload()
  await expect(page.locator('tbody tr').first()).toContainText(fresh.cve_id)
  await expect(page.locator('tr[aria-current=true]')).toContainText(old.cve_id)
  await page.goto(base+'/settings')
  await page.getByLabel('Запоминать раздел',{exact:false}).uncheck()
  await page.getByRole('combobox',{name:'Тема',exact:true}).selectOption('light')
  await page.goto(base+'/vulnerabilities')
  await expect(page.locator('html')).toHaveAttribute('data-theme','light')
  await expect(page.locator('tbody tr').first()).toContainText(old.cve_id)
  await expect(page.locator('tr[aria-current=true]')).toHaveCount(0)
})

test('first visit highlights controls, remembers dismissal and allows replay',async({page})=>{
  await page.route('**/api/v1/**',route=>route.fulfill({json:{
    user:{id:'tour-person',email:'tour@example.org',roles:['READ_ONLY'],permissions:['vulnerability:read']},csrf_token:'test',
  }}))
  await page.goto(base+'/help')
  const welcome=page.getByRole('dialog',{name:'Давайте знакомиться!'})
  await expect(welcome).toBeVisible()
  await welcome.getByText('Начать экскурсию').click()
  await expect(page.locator('.tour-ring')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.locator('.msti-tour')).toHaveCount(0)
  await page.reload()
  await expect(page.getByRole('button',{name:'Повторить экскурсию',exact:true})).toBeVisible()
  await expect.poll(()=>page.evaluate(()=>localStorage.getItem('msti.9.tour-person.welcome'))).toBe('done')
  await page.getByRole('button',{name:'Повторить экскурсию',exact:true}).click()
  await expect(welcome).toBeVisible()
})

test('official source can opt into Tor without submitting an API key',async({page})=>{
  await page.route('**/api/v1/**',route=>{
    if(route.request().url().endsWith('/auth/me'))return route.fulfill({json:{
      user:{email:'test@example.org',roles:['ADMIN'],permissions:['source:read','source:write']},
      csrf_token:'fixture',
    }})
    return route.fulfill({json:[]})
  })
  await page.goto(base+'/sources')
  await page.getByRole('button',{name:'Добавить источник'}).first().click()
  const form=page.getByRole('dialog')
  await form.locator('#source-type').selectOption('NVD_CVE')
  await form.locator('#source-api-key').fill('fake-key')
  const toggle=form.getByRole('switch',{name:'Получать через Tor'})
  await expect(toggle).not.toBeChecked()
  await toggle.check()
  await expect(form.locator('#source-api-key')).toHaveCount(0)
  const saved=page.waitForRequest(r=>r.method()==='POST'&&r.url().endsWith('/sources'))
  await form.getByRole('button',{name:'Сохранить'}).click()
  const request=await saved
  expect(request.postDataJSON().config).toEqual({results_per_page:20,use_tor:true})
})

test('responsive live composer edits a local translation and sends once',async({page})=>{
  const card={id:'13072cab-b262-49e9-aae9-e73d05e02693',cve_id:'CVE-2099-4567',title:'CVE-2099-4567: Editor released a sec',canonical_summary:'Editor released a security update.',version:1,sources:['NVD_CVE'],affected_products:[],categories:[],snapshots_count:1}
  const sent=[]
  await page.route('**/api/v1/**',route=>{
    const req=route.request(), path=new URL(req.url()).pathname
    const reply=json=>route.fulfill({json})
    if(path.endsWith('/auth/me'))return reply({user:{id:'reader',email:'reader@example.org',roles:['ADMIN'],permissions:['vulnerability:read','telegram:write']},csrf_token:'test'})
    if(path.endsWith('/vulnerabilities'))return reply({items:[card],total:1,limit:50,offset:0})
    if(path.endsWith('/timeline'))return reply({items:[],version:1})
    if(path.endsWith(card.id))return reply(card)
    if(path.endsWith('/telegram/translate'))return reply({text:card.cve_id+'\n🔵 Перевод',changed:true})
    if(path.endsWith('/telegram')){
      if(req.method()==='POST'){sent.push(req.postDataJSON());return reply({status:'SENT'})}
      return reply([{id:'1',telegram_id:'-10012345678',delivery:sent.length?{status:'SENT',message_id:27,sent_at:'2026-12-28T00:20:45Z'}:undefined,title:'Team',version:1,live:true,review:false,text:card.cve_id+'\n🔵 Test'}])
    }
    return reply([])
  })
  await page.goto(base+'/vulnerabilities')
  for(const width of [1920,1280,768,390,320]){
    await page.setViewportSize({width,height:850})
    const box=page.getByLabel('Выбрать '+card.cve_id,{exact:true})
    await expect(box).toBeVisible()
    expect((await box.boundingBox()).width).toBeGreaterThanOrEqual(20)
    expect(await page.locator('.feed-list').evaluate(el=>el.scrollWidth-el.clientWidth)).toBeLessThanOrEqual(1)
  }
  await page.getByRole('button',{name:card.cve_id,exact:true}).click()
  const dialog=page.locator('[data-feed-card]')
  await expect(dialog.getByText(/Editor released/)).toHaveCount(1)
  await expect(dialog.getByRole('tab')).toHaveCount(0)
  await expect(dialog.locator('.bulletin-part > h3')).toHaveText(['Карточка','События','История 1','Пост в Telegram'])
  await expect(dialog.locator('#post-editor')).toBeVisible()
  await dialog.getByText('К посту Telegram',{exact:false}).click()
  await expect(dialog.locator('#bulletin-post h3')).toBeInViewport()
  await page.getByRole('button',{name:'Перевести на русский',exact:true}).last().click()
  await expect(page.locator('.tg-message blockquote')).toContainText('Перевод')
  await page.getByText('Изменить пост',{exact:true}).click()
  await page.locator('#post-editor textarea').fill('🔵 Исправлено')
  await expect(page.locator('.tg-message blockquote')).toContainText('Исправлено')
  await page.getByRole('button',{name:'Отправить пост',exact:true}).click()
  await expect(page.getByText('Пост отправлен',{exact:true})).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await page.getByRole('button',{name:card.cve_id,exact:true}).click()
  await expect(page.getByText(/Отправлено в Telegram/)).toBeVisible()
  await expect(page.getByRole('link',{name:/Проверить пост в Telegram/})).toHaveAttribute('href','https://t.me/c/12345678/27')
  await expect(page.getByRole('button',{name:'Отправить пост',exact:true})).toHaveCount(0)
  expect(sent).toEqual([{draft:card.cve_id+'\n🔵 Исправлено'}])
})

test('review dialog wraps long identifiers and keeps the footer accessible',async({page})=>{
  const code='CVE-2099-4567'
  const line='services.wordpress.activatePlugin/'.repeat(50)
  const item={id:'abc',subject:code,title:line,chat_title:'Team',status:'PENDING',reason_code:'APPROVAL_REQUIRED',severity:'HIGH',history:[],matched_products:[],created_at:'2026-12-01T08:00:00Z',text:code+'\n🔵 '+line+'\nhttps://example.org/'+line}
  await page.route('**/api/v1/**',route=>{
    const path=new URL(route.request().url()).pathname
    const reply=json=>route.fulfill({json})
    if(path.endsWith('/auth/me'))return reply({user:{id:'reader',email:'reader@example.org',roles:['ADMIN'],permissions:['moderation:read','moderation:approve']},csrf_token:'test'})
    if(path.endsWith('/moderation'))return reply({items:[item],total:1})
    if(path.endsWith('/moderation/abc'))return reply(item)
    return reply([])
  })
  await page.goto(base+'/moderation')
  await page.locator('.review-row').click()
  await page.getByText('Показать сообщение целиком').click()
  await expect(page.locator('.tg-message')).toContainText(line)
  for(const width of [320,390,768,1440]){
    await page.setViewportSize({width,height:640})
    const modal=page.locator('.review-dialog')
    await expect(modal).toBeVisible()
    await expect(page.getByRole('button',{name:'Одобрить',exact:true})).toBeInViewport()
    expect(await modal.evaluate(el=>[el,...el.querySelectorAll('.review-scroll,.tg-message,.review-actions')].every(n=>n.scrollWidth<=n.clientWidth+1))).toBe(true)
  }
})

test('context, latest events and hourly preview fit narrow screens without sending', async({page})=>{
  const item={id:'13072cab-b262-49e9-aae9-e73d05e02677',cve_id:'CVE-2099-4567',title:'Mail issue',
    canonical_summary:'Ошибка проверки данных.',version:3,sources:['CISA_KEV'],categories:[],snapshots_count:3,
    cvss_vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',cvss_score:9.8,
    affected_products:[{vendor:'Example',product:'Mail',cpe23:'x'.repeat(190),conditions:{},
      version_ranges:[{id:'x',status:'AFFECTED',version_scheme:'SEMVER',fixed:'2.7.1',introduced:'1.0',exact_versions:[],excluded_versions:[]}]}]}
  const chat={id:'a',title:'Team',enabled:true,settings:{publication_mode:'PRIORITY_CVE'},telegram_chat_id:'-1001'}
  const writes=[]
  await page.route('**/api/v1/**',route=>{
    const req=route.request(), path=new URL(req.url()).pathname
    if(req.method()!=='GET')writes.push(path)
    const reply=json=>route.fulfill({json})
    if(path.endsWith('/auth/me'))return reply({user:{id:'reader',email:'reader@example.org',roles:['ADMIN'],permissions:['vulnerability:read','telegram:read','publication:read']},csrf_token:'test'})
    if(path.endsWith('/vulnerabilities'))return reply({items:[item],total:1,limit:50,offset:0})
    if(path.endsWith('/timeline'))return reply({items:[],version:3})
    if(path.endsWith('/lifecycle'))return reply(['Обнаружено','Изменилась оценка CVSS · 5 → 9.8'].map((label,i)=>({at:'2026-12-29T0'+i+':00:00Z',source:'Example',label,gap_seconds:i*3600})))
    if(path.endsWith(item.id))return reply(item)
    if(path.endsWith('/telegram/chats'))return reply({items:[chat],total:1})
    if(path.endsWith('/publications'))return reply([{id:'p',kind:'CVE_HOURLY',status:'PENDING',delivery_key:'x'.repeat(120),
      hourly_preview:'Сводка за час · 1 CVE\n• CVE-2099-1234 · CVSS 6.5',next_attempt_at:'2099-01-01T00:00:00Z'}])
    return reply([])
  })
  await page.goto(base+'/vulnerabilities')
  await page.getByRole('button',{name:item.cve_id,exact:true}).click()
  const card=page.locator('[data-feed-card]')
  await expect(card).toContainText('Исправлено в 2.7.1')
  await expect(card).toContainText('Без участия пользователя')
  await expect(card).toContainText('Эксплуатация подтверждена')
  await expect(card.locator('#bulletin-life li').first()).toContainText('Изменилась оценка')
  await card.getByText('Версии и условия').click()
  async function fits(dialog) {
    for(const width of [1280,768,390,320]){
      await page.setViewportSize({width,height:720})
      await expect.poll(()=>dialog.evaluate(el=>el.scrollWidth-el.clientWidth)).toBeLessThanOrEqual(1)
      await expect.poll(()=>dialog.evaluate(el=>el.getBoundingClientRect().left)).toBeGreaterThanOrEqual(-1)
    }
  }
  await fits(card)
  await page.goto(base+'/chats')
  await expect(page.locator('.chat-table')).toBeVisible()
  await fits(page.locator('.chat-table'))
  await page.getByRole('button',{name:'Сводка за час →'}).click()
  await page.getByText('Предпросмотр сводки').click()
  await expect(page.locator('.tg-message')).toContainText('CVSS 6.5')
  await fits(page.locator('.publication-history'))
  expect(writes).toEqual([])
})
