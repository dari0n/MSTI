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

test('saved feed retains search and rejects unknown views', async () => {
  const { feedUrl, parseView } = await import('../src/lib/feed.ts')
  assert.equal(parseView('constructor'), 'all')
  assert.equal(parseView(['favorites']), 'all')
  assert.equal(feedUrl('all',''), '/vulnerabilities')
  for (const view of ['changed','favorites']) {
    const url = new URL(feedUrl(view,' A & B '), 'https://example.org')
    assert.equal(parseView(url.searchParams.get('view')),view)
    assert.equal(url.searchParams.get('q'),'A & B')
    assert.equal(feedUrl(view,''), '/vulnerabilities?view=' + view)
  }
})

test('product and component filters round trip alongside search and favorites', async () => {
  const { feedUrl, parseTags } = await import('../src/lib/feed.ts')
  assert.deepEqual(parseTags(' #Почта '), ['Почта'])
  assert.deepEqual(parseTags(['#', 'ＯＷＡ', 'owa', 'A   & B']), ['owa', 'A & B'])
  assert.equal(parseTags(Array.from({length: 10}, (_, i) => String(i))).length, 8)
  const url = new URL(feedUrl('favorites', 'CVE', ['C++', 'Почта']), 'https://example.org')
  assert.deepEqual(url.searchParams.getAll('tag'), ['C++', 'Почта'])
  assert.equal(url.searchParams.get('q'), 'CVE')
  assert.equal(url.searchParams.get('view'), 'favorites')
})

test('search mode survives navigation and literal prefixes round-trip', async () => {
  const { feedUrl, parseSearch, searchTerm } = await import('../src/lib/feed.ts')
  for (const [mode, value] of [['=', 'CVE-2099-0001'], ['words:', 'mail patch'], ['', '=test'], ['', 'words:test'], ['', 'literal:test']]) {
    const url = new URL(feedUrl('all', searchTerm(mode, value)), 'https://example.org')
    assert.deepEqual(parseSearch(url.searchParams.get('q')), { mode, value })
    assert.equal(searchTerm(mode, ' '), '')
  }
})
