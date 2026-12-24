import assert from 'node:assert/strict'
import test from 'node:test'
import { cn } from '../src/lib/utils.ts'

test('later spacing overrides defaults without dropping responsive styles', () => {
  assert.equal(cn('p-2 md:p-6', 'p-4'), 'md:p-6 p-4')
})

test('conditional classes do not activate disabled flags', () => {
  assert.equal(cn(['flex', null, false], { hidden: false, active: true }), 'flex active')
})

test('login page renders HTML', { skip: !process.env.TEST_WEB_URL }, async () => {
  const response = await fetch(new URL('/login', process.env.TEST_WEB_URL), {
    redirect: 'manual', signal: AbortSignal.timeout(10000)
  })
  assert.equal(response.status, 200)
  assert.match(response.headers.get('content-type') ?? '', /text\/html/)
  assert.match(await response.text(), /<body\b/i)
})
