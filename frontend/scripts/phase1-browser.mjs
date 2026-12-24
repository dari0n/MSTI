import { chromium } from 'playwright'
import { createHmac } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'

const baseURL = process.env.MAILSEC_TEST_BASE_URL || 'http://localhost:8080'
const email = process.env.MAILSEC_TEST_EMAIL
const password = process.env.MAILSEC_TEST_PASSWORD
const secret = process.env.MAILSEC_TEST_TOTP_SECRET
if (!email || !password || !secret) throw new Error('Set MAILSEC_TEST_EMAIL, MAILSEC_TEST_PASSWORD and MAILSEC_TEST_TOTP_SECRET')
const evidenceDir = resolve('../.verification')
mkdirSync(evidenceDir, { recursive: true })

function totp(key) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const char of key.replace(/=+$/, '').toUpperCase()) {
    const value = alphabet.indexOf(char)
    if (value < 0) throw new Error('Invalid base32 secret')
    bits += value.toString(2).padStart(5, '0')
  }
  const bytes = []
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2))
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)))
  const digest = createHmac('sha1', Buffer.from(bytes)).update(counter).digest()
  const offset = digest[digest.length - 1] & 0xf
  const code = ((digest[offset] & 0x7f) << 24 | digest[offset + 1] << 16 | digest[offset + 2] << 8 | digest[offset + 3]) % 1000000
  return String(code).padStart(6, '0')
}

const browser = await chromium.launch({ headless: true })
const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, locale: 'ru-RU' })
const page = await context.newPage()
const consoleErrors = []
const notFound = []
const requestFailures = []
page.on('console', (message) => { if (message.type() === 'error') consoleErrors.push(message.text()) })
page.on('response', (response) => { if (response.status() === 404) notFound.push(response.url()) })
page.on('requestfailed', (request) => requestFailures.push(`${request.method()} ${request.url()}: ${request.failure()?.errorText}`))
const suffix = Date.now()
const realChat = Boolean(process.env.MAILSEC_TEST_CHAT_ID)
const chatId = realChat ? Number(process.env.MAILSEC_TEST_CHAT_ID) : -1009990000000 - Number(String(suffix).slice(-7))
const title = realChat ? 'MailSec_TI' : `Browser Verification ${suffix}`
const updatedTitle = realChat ? 'MailSec_TI — Security Intelligence' : `${title} Updated`

async function shot(name) { await page.screenshot({ path: resolve(evidenceDir, `${name}.png`), fullPage: true }) }
async function reason(text, confirm) {
  await page.getByLabel('Причина действия').fill(text)
  await page.getByRole('button', { name: confirm, exact: true }).click()
}

try {
  await page.goto(`${baseURL}/login`, { waitUntil: 'networkidle' })
  await page.getByRole('heading', { name: 'Вход в систему' }).waitFor()
  await shot('01-login')
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Пароль').fill(password)
  await page.getByRole('button', { name: 'Продолжить' }).click()
  await page.getByRole('heading', { name: 'Подтвердите вход' }).waitFor()
  await page.getByLabel('Код подтверждения').fill(totp(secret))
  await page.getByRole('button', { name: 'Подтвердить', exact: true }).click()
  await page.waitForURL(`${baseURL}/`)
  await page.getByRole('heading', { name: 'Обзор системы' }).waitFor()
  await page.getByRole('region', { name: 'Ключевые показатели' }).waitFor()
  await shot('02-dashboard')

  const responsive = []
  for (const width of [375, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 })
    await page.waitForTimeout(100)
    const dimensions = await page.evaluate(() => ({ viewport: window.innerWidth, content: document.documentElement.scrollWidth }))
    responsive.push({ width, ...dimensions, pass: dimensions.content <= dimensions.viewport })
    if (width === 375) await shot('03-mobile-dashboard')
  }
  await page.setViewportSize({ width: 1440, height: 1000 })

  await page.getByRole('link', { name: 'Telegram-чаты', exact: true }).first().click()
  await page.getByRole('heading', { name: 'Telegram-чаты', exact: true }).waitFor()
  const existingRealChat = realChat
    ? await page.getByRole('button', { name: `Тест: ${updatedTitle}`, exact: true }).waitFor({ timeout: 5000 }).then(() => true).catch(() => false)
    : false
  if (!existingRealChat) {
    await page.getByRole('button', { name: 'Добавить чат', exact: true }).click()
    await page.getByLabel('Telegram Chat ID').fill(String(chatId))
    await page.getByLabel('Название').fill(title)
    await page.getByLabel('Описание').fill('Временный чат сквозной проверки Phase 1')
    await page.getByRole('button', { name: 'Добавить чат', exact: true }).last().click()
    await page.getByText(title, { exact: true }).waitFor()
    await page.getByRole('button', { name: `Разрешить: ${title}`, exact: true }).click()
    await reason('Browser end-to-end whitelist verification', 'Разрешить')
    await page.getByRole('button', { name: `Тест: ${title}`, exact: true }).waitFor()
    await page.waitForTimeout(300)

    await page.getByRole('button', { name: `Редактировать: ${title}`, exact: true }).click()
    await page.getByLabel('Название').fill(updatedTitle)
    await page.getByLabel('Режим публикации').selectOption('AUTOMATIC')
    await page.getByRole('button', { name: 'Сохранить изменения' }).click()
    await page.getByText(updatedTitle, { exact: true }).waitFor()
  }
  await shot('04-chats')

  await page.getByRole('button', { name: `Тест: ${updatedTitle}`, exact: true }).click()
  await page.getByRole('dialog').getByText('Тестовое сообщение').first().waitFor()
  if (realChat) await page.getByRole('dialog').locator('article').first().getByText('Доставлено', { exact: true }).waitFor({ timeout: 30000 })
  else await page.getByText(/MAILSEC_TELEGRAM_BOT_TOKEN is not configured|chat not found/).waitFor({ timeout: 30000 })
  await shot('05-publication-outbox')
  await page.keyboard.press('Escape')
  await page.getByRole('dialog').waitFor({ state: 'hidden' })

  await page.getByRole('link', { name: 'Аудит', exact: true }).first().click()
  await page.getByRole('cell', { name: 'telegram.test.enqueue', exact: true }).first().waitFor()
  await page.getByRole('button', { name: 'Подробнее: telegram.chat.update', exact: true }).first().click()
  await page.getByText('После изменения', { exact: true }).waitFor()
  await page.keyboard.press('Escape')
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  await shot('06-audit')

  await page.getByRole('link', { name: 'Настройки', exact: true }).first().click()
  await page.getByText(realChat ? 'Токен настроен' : 'Токен не настроен — реальная доставка недоступна').waitFor()
  const publishingSwitch = page.getByRole('switch', { name: 'Глобальная отправка' })
  if (await publishingSwitch.getAttribute('aria-checked') !== 'true') throw new Error('Expected publishing to start enabled')
  await publishingSwitch.click()
  await reason('Browser verification of emergency stop', 'Остановить отправку')
  await page.getByText('Глобальная остановка активна. Новые и существующие публикации блокируются.').waitFor()
  await publishingSwitch.click()
  await reason('Restore default after browser verification', 'Возобновить отправку')
  await page.getByText('Публикации разрешены глобально. Доставка возможна только в включённые чаты.').waitFor()
  await page.getByLabel('Часовой пояс IANA').fill('Europe/Moscow')
  await page.getByRole('button', { name: 'Сохранить параметры' }).click()
  await reason('Browser verification of general settings', 'Сохранить')
  await page.getByText('Настройки сохранены').last().waitFor()
  await page.getByRole('dialog').waitFor({ state: 'hidden' })
  await shot('07-settings')

  await page.getByRole('link', { name: 'Telegram-чаты', exact: true }).first().click()
  await page.getByText(updatedTitle, { exact: true }).waitFor()
  if (!realChat) {
    await page.getByRole('button', { name: `Удалить: ${updatedTitle}`, exact: true }).click()
    await reason('Cleanup after browser verification', 'Удалить')
    await page.getByText(updatedTitle, { exact: true }).waitFor({ state: 'detached' })
  }

  await page.getByRole('button', { name: 'Выйти из системы' }).click()
  await page.getByRole('heading', { name: 'Вход в систему' }).waitFor()
  const performance = await page.evaluate(() => {
    const resources = performance.getEntriesByType('resource')
    return { requests: resources.length, transferBytes: resources.reduce((sum, entry) => sum + (entry.transferSize || 0), 0) }
  })
  const report = { passed: consoleErrors.length === 0 && notFound.length === 0 && requestFailures.length === 0 && responsive.every((item) => item.pass), consoleErrors, notFound, requestFailures, responsive, performance }
  writeFileSync(resolve(evidenceDir, 'browser-report.json'), JSON.stringify(report, null, 2))
  console.log(JSON.stringify(report, null, 2))
  if (!report.passed) process.exitCode = 1
} finally {
  await browser.close()
}
