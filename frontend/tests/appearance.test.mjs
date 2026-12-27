import test from 'node:test'
import assert from 'node:assert/strict'
import {readPreferences, defaults, styles, riskStyles, chipStyle, tagHue, riskBand} from '../src/lib/workspace.ts'

test('existing user colors and disabled motion survive all style switches',()=>{
  for (const style of Object.keys(styles)) for (const riskStyle of Object.keys(riskStyles)) {
    const prefs=readPreferences(JSON.stringify({style,riskStyle,colors:{owa:'#ffcfab'},motion:false}))
    assert.equal(prefs.style,style)
    assert.equal(prefs.riskStyle,riskStyle)
    assert.equal(prefs.motion,false)
    assert.equal(chipStyle(prefs,' #OWA ').backgroundColor,'#ffcfab')
  }
})
test('unrecognized styles fall back safely and automatic tags can be disabled',()=>{
  const prefs=readPreferences('{"style":"constructor","riskStyle":"__proto__","autoTags":false}')
  assert.equal(prefs.style,defaults.style)
  assert.equal(prefs.riskStyle,defaults.riskStyle)
  assert.equal(chipStyle(prefs,'Exchange'),undefined)
  assert.deepEqual(chipStyle(defaults,'#Ｅxchange'),chipStyle(defaults,'exchange'))
  assert.equal(new Set(['Exchange','OWA','SMTP','IMAP','POP3'].map(tagHue)).size,5)
  assert.equal(tagHue('My New Tag'),tagHue('my   new TAG'))
})
test('CVSS boundaries, zero and unknown are distinct',()=>{
  for (const [band,scores] of Object.entries({critical:[9,10],high:[7,8.9],medium:[4,6.9],low:[.1,3.9],zero:[0],none:[null,NaN,-.1,10.1]}))
    for (const score of scores) assert.equal(riskBand(score),band)
})
