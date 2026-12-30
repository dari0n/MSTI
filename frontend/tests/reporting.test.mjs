import test from 'node:test'
import assert from 'node:assert/strict'
import {chartWindow,successRate} from '../src/lib/reporting.ts'

test('only a perfect period displays 100% and a missing run is not a failed run',()=>{
  assert.equal(successRate(0,0),'Нет запусков')
  assert.equal(successRate(0,1),'0% · 0/1')
  assert.equal(successRate(1,1),'100% · 1/1')
  assert.equal(successRate(999,1000),'99,9% · 999/1000')
  assert.equal(successRate(9999,10000),'>99,9% · 9999/10000')
  assert.equal(successRate(1,10000),'<0,1% · 1/10000')
})
test('the latest window and previous windows cover the whole month at every width',()=>{
  const dates=Array.from({length:30},(_,i)=>String(i+1))
  for(const width of [0,230,305,490,970,1200,1800]){
    let view=chartWindow(width,12345,dates,'')
    assert.equal(view.visibleDays.at(-1),'30')
    const seen=new Set(view.visibleDays)
    while(view.start){
      const prev=chartWindow(width,12345,dates,'',view.start)
      assert.equal(prev.end,view.start)
      assert.deepEqual(chartWindow(width,12345,dates,'',prev.end+prev.capacity),view)
      prev.visibleDays.forEach(day=>seen.add(day))
      view=prev
    }
    assert.equal(seen.size,30)
    assert.ok(chartWindow(width,10,dates,'4').visibleDays.includes('4'))
  }
})
