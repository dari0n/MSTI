import { test, expect } from '@playwright/test'
import { inspectLayout } from './layout-audit.mjs'
import { mockNews } from './news-fixture.mjs'

const base = process.env.TEST_WEB_URL || 'http://127.0.0.1:3100'
const sizes = [[3840,2160],[2560,1440],[1920,1080],[1536,864],[1366,768],[1280,720],[768,1024],[390,844],[412,915],[360,800]]

test('layout detector catches overlap, clipping and horizontal overflow', async ({page})=>{
  await page.setContent('<!doctype html><html><body><button style="position:absolute;left:5px;top:5px">First</button><button style="position:absolute;left:8px;top:6px">Second</button><p style="width:8px;overflow:hidden">Unbreakable</p><div style="width:200vw;height:10px"></div><input style="width:25px" placeholder="Long search label"></body></html>')
  const issues=await page.locator('body').evaluate(inspectLayout)
  for(const type of ['horizontal','clipped','overlap','placeholder'])
    expect(issues.join(' | ')).toContain(type+':')
})

for (const [width,height] of sizes) for (const theme of ['light','dark']) {
  const id=width+'x'+height+'-'+theme
  test('visual '+id,async({page},info)=>{
    test.setTimeout(90000)
    await page.setViewportSize({width,height})
    await page.emulateMedia({colorScheme:theme,reducedMotion:'reduce'})
    await page.addInitScript(theme=>{
      localStorage.setItem('msti.9.reader.welcome','done')
      localStorage.setItem('msti.9.reader.prefs',JSON.stringify({theme,motion:false,resume:false}))
    },theme)
    const {item,writes}=await mockNews(page)
    async function inspect(view,selector='body') {
      await test.step(view,async()=>{
        await expect(page.locator('html')).toHaveAttribute('data-theme',theme)
        const layer=page.locator(selector)
        await expect(layer).toBeVisible()
        await page.evaluate(async()=>{
          await document.fonts.ready
          await Promise.all(document.getAnimations().filter(a=>a.effect?.getTiming().iterations!==Infinity)
            .map(a=>a.finished.catch(()=>{})))
        })
        const image=await page.screenshot({animations:'disabled',caret:'hide',fullPage:selector==='body'})
        await info.attach(id+'-'+view+'.png',{body:image,contentType:'image/png'})
        const problems=await layer.evaluate(inspectLayout)
        if(problems.length)console.log(id,view,problems.join(' | '))
        expect.soft(problems,id+' '+view).toEqual([])
      })
    }
    await page.goto(base+'/vulnerabilities')
    const entry=page.getByRole('button',{name:item.cve_id,exact:true})
    await expect(entry).toBeVisible()
    await inspect('feed')
    if(width===1280){
      const jump=page.getByLabel('Номер страницы')
      const box=page.getByLabel('Выбрать '+item.cve_id,{exact:true})
      await box.check()
      await expect(jump).toBeDisabled()
      await box.uncheck()
      await jump.fill('3')
      await page.getByRole('button',{name:'Перейти',exact:true}).click()
      await expect(page.getByRole('button',{name:'CVE-2099-4667',exact:true})).toBeVisible()
      await expect(page.getByLabel('Следующая страница')).toBeDisabled()
      await jump.fill('1')
      await jump.press('Enter')
      await expect(entry).toBeVisible()
    }
    const columns=page.locator('[data-tour=columns]')
    await columns.click()
    await expect(page.getByLabel('Ширина CVSS')).toBeVisible()
    await inspect('columns')
    await columns.click()
    await entry.click()
    const card=page.locator('[data-feed-card]')
    await expect(card.locator('#bulletin-life li')).toHaveCount(2)
    await card.getByText('Версии и условия').click()
    await card.evaluate(el=>el.scrollTop=0)
    await inspect('card','[data-feed-card]')
    await card.locator('#bulletin-life').evaluate(el=>el.scrollIntoView({block:'start'}))
    await inspect('events','[data-feed-card]')
    await page.goto(base+'/chats')
    const hourly=page.getByRole('button',{name:'Сводка за час →'})
    await expect(hourly).toBeVisible()
    await inspect('channels')
    await hourly.click()
    await page.getByText('Предпросмотр сводки').click()
    await expect(page.locator('.tg-message')).toContainText('CVSS 6.5')
    await inspect('digest','.publication-history')
    await page.goto(base+'/moderation')
    await page.locator('.review-row').click()
    await page.getByText('Показать сообщение целиком').click()
    await expect(page.getByRole('button',{name:'Одобрить',exact:true})).toBeInViewport()
    await page.locator('.review-scroll').evaluate(el=>el.scrollTop=0)
    await inspect('review','.review-dialog')
    await page.goto(base+'/statistics?days=30')
    const today=page.getByRole('button',{name:'2026-12-30 · 9–10 · 30'})
    await expect(today).toBeVisible()
    await expect(page.getByRole('button',{name:'+ OWA'})).toBeVisible()
    await today.click()
    const sample=page.getByRole('link',{name:item.cve_id,exact:true})
    await expect(sample).toBeVisible()
    await inspect('heatmap')
    if(width<=768) {
      await page.getByRole('button',{name:'Предыдущие дни'}).click()
      await expect(today).toHaveCount(0)
      await expect(sample).toHaveCount(0)
      await page.getByRole('button',{name:'Следующие дни'}).click()
      await expect(today).toBeVisible()
    }
    await page.getByRole('button',{name:'Качество источников'}).click()
    await expect(page.locator('.quality-grid')).toContainText('99,9% · 999/1000')
    await inspect('quality')
    await page.getByRole('button',{name:'Доступность источников'}).click()
    await expect(page.locator('.source-days li')).toHaveCount(30)
    await inspect('availability')
    await page.goto(base+'/settings')
    await expect(page.getByRole('heading',{name:'Горячие клавиши'})).toBeVisible()
    await inspect('preferences')
    await page.goto(base+'/server')
    await expect(page.getByText('Фоновые задачи отвечают')).toBeVisible()
    await inspect('server')
    if(width===1920){
      await page.route('**/system/status',route=>route.fulfill({status:503,json:{}}))
      await page.getByRole('button',{name:'Обновить',exact:true}).click()
      await expect(page.getByText(/устаревшие данные/)).toBeVisible()
      await expect(page.getByText('Последний цикл сбора')).toBeVisible()
    }
    expect(writes).toEqual([])
  })
}
