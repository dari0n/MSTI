import test from 'node:test'
import assert from 'node:assert/strict'
import {boldLength,scheduleQuery} from '../src/lib/telegram.ts'

test('preview highlights only the first line and publisher labels',()=>{
  assert.equal(boldLength('High',0),4)
  assert.equal(boldLength('Продукты: Exchange',1),'Продукты:'.length)
  assert.equal(boldLength('https://example.org',2),0)
})
test('date is optional and a past or invalid date cannot trigger instant publication',()=>{
  assert.equal(scheduleQuery(''),'')
  assert.equal(scheduleQuery('not-a-date'),null)
  assert.equal(scheduleQuery('2001-01-01T10:00'),null)
})
test('schedule uses the device timezone and transmits UTC with minute precision',()=>{
  const when='2032-12-01T13:15'
  const params=new URLSearchParams(scheduleQuery(when,0))
  assert.equal(params.get('scheduled_at'),new Date(2032,11,1,13,15).toISOString())
})
