// Runs inside the test browser. Check the active layer, not the page behind a modal.
export function inspectLayout(root) {
  const problems = new Set()
  const tolerance = 2
  const viewport = document.documentElement.clientWidth
  const name = el => el.tagName.toLowerCase() + ' ' + (el.id || el.getAttribute('aria-label') ||
    el.textContent.trim().replace(/\s+/g,' ').slice(0,45) || el.classList[0] || '')
  const visible = el => !el.closest('details:not([open]) > :not(summary)') &&
    el.checkVisibility({visibilityProperty:true}) && el.getClientRects().length && !el.closest('.sr-only,[hidden]') &&
    getComputedStyle(el).visibility !== 'hidden' && el.getBoundingClientRect().width > 1
  const control = 'button,a[href],input,select,textarea,summary,[role=tab],[role=button]'
  const targets = [...root.querySelectorAll(control)].filter(visible)
  const layers = [root,...root.querySelectorAll('main,header,section,article,form,.panel,.tg-message,.chat-table,.feed-list,.review-scroll,.review-actions,.heat-grid,.quality-grid,.source-days,.personal-settings')]
  if (document.documentElement.scrollWidth > viewport + tolerance) problems.add('horizontal: document')
  for (const el of layers.filter(visible)) {
    const box = el.getBoundingClientRect()
    if (box.left < -tolerance || box.right > viewport+tolerance || el.scrollWidth > el.clientWidth+tolerance)
      problems.add('horizontal: '+name(el)+' ('+el.scrollWidth+'/'+el.clientWidth+')')
  }
  // Compare actual line fragments, avoiding false collisions for wrapped links.
  const fragments = targets.flatMap(el=>[...el.getClientRects()].map(r=>({el,r})))
  for (const [i,{el,r}] of fragments.entries()) {
    if (r.left < -tolerance || r.right > viewport+tolerance) problems.add('outside: '+name(el))
    for (const {el:other,r:b} of fragments.slice(i+1)) {
      if (el.contains(other) || other.contains(el)) continue
      if (Math.min(r.right,b.right)-Math.max(r.left,b.left)>tolerance &&
          Math.min(r.bottom,b.bottom)-Math.max(r.top,b.top)>tolerance)
        problems.add('overlap: '+name(el)+' / '+name(other))
    }
  }
  const probe = document.createElement('span')
  probe.style.cssText = 'position:fixed;left:0;top:0;visibility:hidden;white-space:pre;width:max-content'
  document.body.append(probe)
  for (const input of root.querySelectorAll('input[placeholder]')) {
    if (!visible(input) || input.value) continue
    const style = getComputedStyle(input)
    const placeholder = getComputedStyle(input,'::placeholder')
    probe.style.font = placeholder.font || style.font
    probe.style.letterSpacing = placeholder.letterSpacing
    probe.textContent = input.placeholder
    const available = input.clientWidth-parseFloat(style.paddingLeft)-parseFloat(style.paddingRight)
    const width = probe.getBoundingClientRect().width
    if (width>available+tolerance)
      problems.add('placeholder: '+name(input)+' / '+input.placeholder+' ('+width+'/'+available+')')
  }
  probe.remove()
  for (const button of root.querySelectorAll('.review-actions button')) {
    if (!visible(button)) continue
    const range = document.createRange()
    range.selectNodeContents(button)
    const lines = new Set([...range.getClientRects()].filter(r=>r.width>0).map(r=>Math.round(r.top)))
    if (!button.querySelector('svg')?.checkVisibility() && lines.size>1) problems.add('split label: '+name(button))
  }
  for (const el of root.querySelectorAll('*')) {
    if (!visible(el) || el.closest('svg,.truncate,[class*="line-clamp-"]')) continue
    const css = getComputedStyle(el)
    const hasText = el.textContent.trim() || el.matches('input,textarea')
    if (!hasText || !el.clientWidth) continue
    const clipped = value => value==='hidden'||value==='clip'
    const wide = el.scrollWidth - el.clientWidth > tolerance
    const tall = el.scrollHeight - el.clientHeight > tolerance
    if ((wide && (clipped(css.overflowX) || el.matches('button,summary,[role=tab]'))) ||
        (tall && (clipped(css.overflowY) || el.matches('button,summary,[role=tab]'))))
      problems.add('clipped: '+name(el)+' ('+el.scrollWidth+'×'+el.scrollHeight+' in '+el.clientWidth+'×'+el.clientHeight+')')
  }
  return [...problems]
}
