import { test, expect } from '@playwright/test'

const base = process.env.TEST_WEB_URL || 'http://127.0.0.1:3100'
if (process.env.TEST_CHROME) test.use({ launchOptions: { executablePath: process.env.TEST_CHROME } })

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
