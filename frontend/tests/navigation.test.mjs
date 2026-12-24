import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { sections, sectionAt, availableSections } from '../src/lib/sections.ts'
import { guide } from '../src/lib/guide.ts'

test('sections have unique routes, pages and contextual help', () => {
  assert.equal(new Set(sections.map(s => s.to)).size, sections.length)
  for (const s of sections) {
    assert.ok(existsSync(new URL('../src/app' + (s.to === '/' ? '' : s.to) + '/page.tsx', import.meta.url)), s.to)
    if (s.to !== '/help') assert.ok(guide.some(c => c.id === (s.to.slice(1) || 'overview')), s.to)
    assert.equal(sectionAt(s.to), s)
  }
})

test('permissions and matching', () => {
  assert.deepEqual(availableSections([]).map(s => s.to), ['/help'])
  assert.equal(availableSections(['source:read'], 'STIX').length, 0)
  assert.equal(availableSections(['source:write'], '  stix ')[0].to, '/stix')
  assert.equal(sectionAt('/sources/123')?.to, '/sources')
  assert.equal(sectionAt('/sources-old'), undefined)
})
