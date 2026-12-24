import test from 'node:test'
import assert from 'node:assert/strict'
import { defaults, readPreferences, restoreUrl } from '../src/lib/workspace.ts'
import { readFeed } from '../src/lib/feedState.ts'
import { availableSections } from '../src/lib/sections.ts'

test('preferences tolerate missing, damaged or duplicate layout data',()=>{
  assert.deepEqual(readPreferences('bad'),defaults)
  const prefs=readPreferences(JSON.stringify({theme:'light',resume:false,size:100,order:['posts','posts','fake'],bindings:{next:'KeyW'}}))
  assert.equal(prefs.order[0],'posts')
  assert.deepEqual(new Set(prefs.order),new Set(defaults.order))
  assert.equal(prefs.resume,false)
  assert.equal(prefs.size,100)
  assert.deepEqual(prefs.bindings,defaults.bindings)
  assert.equal(readPreferences(JSON.stringify(prefs)).theme,'light')
  assert.deepEqual(readPreferences('{"size":999,"theme":"invalid"}'),defaults)
})
test('startup restores only permitted screens and recognised filters',()=>{
  const routes=availableSections(['vulnerability:read']).map(s=>s.to)
  assert.ok(routes.includes('/settings'))
  for(const invalid of ['//example.org','/users','javascript:alert(1)','/login','/\\example.org']) assert.equal(restoreUrl(invalid,routes),'/')
  assert.equal(restoreUrl('/vulnerabilities?tag=mail&tag=owa&view=changed&token=x',routes),'/vulnerabilities?tag=mail&tag=owa&view=changed')
  assert.equal(restoreUrl('/statistics?days=14&min=9&module=quality',routes),'/statistics?days=14&min=9&module=quality')
})
test('resume preserves timestamp precision without persisting card contents',()=>{
  const record={asOf:'2026-12-24T14:35:50.000389Z',id:'13072cab-b262-49e9-aae9-e73d05e02699',label:'entry',tab:'life'}
  assert.deepEqual(readFeed(JSON.stringify({...record,summary:'private',draft:'no'})),record)
  assert.deepEqual(readFeed('oops'),{})
  assert.equal(readFeed('{"id":"?","label":"x"}').id,undefined)
})
