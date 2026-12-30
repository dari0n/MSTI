import test from 'node:test'
import assert from 'node:assert/strict'
import {bulletinText} from '../src/lib/bulletin.ts'

test('suppress repeated bulletin title, identifier and truncated lead',()=>{
  const id='CVE-2099-1000',body='Editor released a security update. Read the advisory.'
  for(const title of [id,id+': Editor released a sec', 'Editor  released…',body,'EDITOR RELEASED A SECURITY UPDATE.']){
    assert.deepEqual(bulletinText({cve_id:id,title,canonical_summary:id+' — '+body}),{heading:'',body})
  }
})
test('keep useful headlines and single-field advisories',()=>{
  assert.deepEqual(bulletinText({advisory_id:'GHSA-abcd',title:'GHSA-abcd: Mail',canonical_summary:'New release'}),{heading:'Mail',body:'New release'})
  assert.equal(bulletinText({title:'Only title'}).body,'Only title')
  assert.equal(bulletinText({cve_id:'CVE-2099-1234',title:'CVE-2099-12345: other'}).body,'CVE-2099-12345: other')
})

test('reference shortcuts do not duplicate the primary source',async()=>{
  const {bulletinLinks}=await import('../src/lib/bulletin.ts')
  const item={cve_id:'CVE-2099-1234',advisory_id:'GHSA-abcd',source_links:[{url:'https://nvd.nist.gov/vuln/detail/CVE-2099-1234/'}]}
  assert.deepEqual(bulletinLinks(item).map(([label])=>label),['CVE.org','GitHub Advisory'])
})
