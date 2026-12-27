import test from 'node:test'
import assert from 'node:assert/strict'
import { leadTime, decisions } from '../src/lib/signals.ts'
import { availableSections } from '../src/lib/sections.ts'

test('signal queue is restricted and has six decisions', () => {
  assert.equal(availableSections(['source:read'],'ранние').length,0)
  assert.equal(availableSections(['source:write'],'ранние')[0].to,'/signals')
  assert.equal(Object.keys(decisions).length,6)
})

test('lead time handles timezone offsets and missing or later reports', () => {
  const date = '2026-01-01T04:00:00+03:00'
  assert.equal(leadTime(date,'2026-01-01T02:05:00Z'),'1 ч 5 мин')
  assert.equal(leadTime(date,'2026-01-01T01:10:00Z'),'10 мин')
  for (const end of [null, 'bad', date,'2026-01-01T00:00:00Z']) assert.equal(leadTime(date,end),'')
})
