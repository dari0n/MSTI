import test from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { allowed, suggest } from '../src/lib/suggest.ts'

const words = { mail: ['Exchange Server', 'Exim'], vendors: ['Example', 'EXIM'], extra: ['Почта'] }
test('topic priority, new files, Cyrillic, minimum length and duplicate suppression', () => {
  assert.deepEqual(suggest(words,'filter-vendor','ex',2).map(m=>m.label), ['EXIM','Example','Exchange Server'])
  assert.deepEqual(suggest(words,'filter-product','ex',2).map(m=>m.label), ['Exim','Exchange Server','Example'])
  assert.equal(suggest(words,'','для по',6)[0].start, 4)
  assert.equal(suggest(words,'','для по',6)[0].label,'Почта')
  assert.deepEqual(suggest(words,'','п',1),[])
  assert.deepEqual(suggest(words,'','почта',5),[])
})
test('completion respects caret and multi-word phrases', () => {
  const s='test Exchange S далее'
  const m=suggest(words,'',s,15)[0]
  assert.equal(s.slice(0,m.start)+m.label+s.slice(15),'test Exchange Server далее')
})
test('do not complete secrets or structured input', () => {
  const field={type:'text',id:'reason'}
  assert.ok(allowed(field))
  assert.ok(allowed({...field,type:'textarea'}))
  for (const type of ['password','number','email','url','file']) assert.ok(!allowed({...field,type}))
  for (const id of ['code','source-api-key','source-github-token','enrollment-code']) assert.ok(!allowed({...field,id}))
})
test('production dictionaries include every text file', {skip:!process.env.TEST_WEB_URL}, async () => {
  const response=await fetch(new URL('/dictionaries.json', process.env.TEST_WEB_URL))
  const data=await response.json()
  const dir=new URL('../dictionaries/', import.meta.url)
  for(const file of readdirSync(dir).filter(f=>f.endsWith('.txt'))) {
    const lines=readFileSync(new URL(file,dir),'utf8').split(/\r?\n/).map(s=>s.trim()).filter(s=>s && !s.startsWith('#'))
    assert.deepEqual(data[file.slice(0,-4)],lines)
  }
})
