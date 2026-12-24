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
