import test from 'node:test'
import assert from 'node:assert/strict'
import {normalizeLayout, columnKeys, widths, colorKey, safeColors, tagStyle, newLabel, readPreferences} from '../src/lib/workspace.ts'
import {tourSteps,positionCard} from '../src/lib/tour.ts'

test('layout restores order and always keeps identifiers',()=>{
  const layout=normalizeLayout({columns:['seen','seen','bad'],off:['entry','seen','bad']})
  assert.deepEqual(layout.columns,['seen',...columnKeys.filter(k=>k!=='seen')])
  assert.deepEqual(layout.off,['seen'])
})
test('widths stay within bounds even with broken storage',()=>{
  const layout=normalizeLayout({widths:{entry:5000,seen:-1,cvss:NaN}})
  assert.deepEqual(layout.widths,{...widths,entry:800,seen:widths.seen-20})
})
test('personal preferences survive a reload',()=>{
  const prefs=readPreferences('{"notify":false,"layout":{"off":["open"]},"colors":{"owa":"#123456"}}')
  assert.equal(prefs.notify,false)
  assert.deepEqual(prefs.layout.off,['open'])
  assert.deepEqual(readPreferences(JSON.stringify(prefs)),prefs)
})
test('colors reject unsafe CSS and choose readable foregrounds',()=>{
  const colors=safeColors({owa:'#eeeeee',smtp:'#003311',bad:'url(x)',other:1})
  assert.deepEqual(Object.keys(colors),['owa','smtp'])
  assert.equal(colorKey(' #Ｅxchange  Server '),'exchange server')
  assert.equal(tagStyle(colors,' #OWA ').color,'#000')
  assert.equal(tagStyle(colors,'SMTP').color,'#fff')
  assert.equal(tagStyle(colors,'constructor'),undefined)
})
test('Russian notification counts',()=>{
  for(const [count,end] of [[1,'новая запись'],[2,'новые записи'],[5,'новых записей'],[11,'новых записей'],[21,'новая запись'],[112,'новых записей']])
    assert.ok(newLabel(count).endsWith(count+' '+end))
})
test('tour respects permissions',()=>{
  assert.deepEqual(tourSteps([]).map(s=>s.target),['finder','preferences'])
  const reader=tourSteps(['vulnerability:read'])
  assert.equal(reader.length,7)
  assert.ok(!reader.some(s=>s.text.includes('Доступности')))
  assert.ok(tourSteps(['source:read','vulnerability:read']).some(s=>s.text.includes('Доступности')))
})
test('tour card fits narrow viewports above or below the highlight',()=>{
  for(const top of [12,490]){
    const pos=positionCard(320,600,{left:280,right:310,top,bottom:top+60},240)
    assert.ok(pos.left>=12&&pos.left+pos.width<=308)
    assert.ok(top===12?pos.top>72:pos.top+240<490)
  }
})
