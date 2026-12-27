import test from 'node:test'
import assert from 'node:assert/strict'
import { citationTarget } from '../src/lib/references.ts'

test('onion label uses the hostname only', () => {
  assert.equal(citationTarget('http://sub.demo.ONION.:8080/report').onion, true)
  for (const url of ['https://a.onion.example/', 'https://example.org/a.onion', 'https://a.org/?q=.onion']) {
    assert.equal(citationTarget(url).onion, false)
  }
})
test('untrusted links reject credentials, malformed hosts and executable schemes', () => {
  for (const value of [null, 'javascript:1', 'https://test.onion@evil.org','https://a.org:99999', 'https://a.org:0','https://a.org/\n','https://example.org\\@test.onion','https://a.org/\u202e']) {
    assert.equal(citationTarget(value), null)
  }
})
