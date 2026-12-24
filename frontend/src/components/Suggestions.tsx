'use client'

import { useEffect } from 'react'
import { allowed, suggest, type Words } from '@/lib/suggest'

type Field = HTMLInputElement | HTMLTextAreaElement

export function Suggestions() {
  useEffect(() => {
    let words: Words = {}
    let active: Field | null = null
    let index = -1
    const controller = new AbortController()
    const menu = document.createElement('div')
    menu.id = 'word-suggestions'
    menu.className = 'fixed inset-auto z-[100] m-0 overflow-y-auto rounded-lg border bg-popover p-1 text-sm text-popover-foreground shadow-xl'
    menu.setAttribute('role', 'listbox')
    menu.setAttribute('aria-label', 'Подсказки')
    menu.setAttribute('popover', 'manual')

    function close() {
      active?.removeAttribute('aria-controls')
      active?.removeAttribute('aria-activedescendant')
      active = null
      index = -1
      menu.remove()
      menu.replaceChildren()
    }

    function show(field: EventTarget | null) {
      close()
      if (!(field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement)
        || !allowed(field) || field !== document.activeElement) return
      const end = field.selectionStart
      if (end == null || end !== field.selectionEnd) return
      const value = field.value
      const tail = value.slice(end).replace(/^[\p{L}\p{N}_-]+/u, '')
      const matches = suggest(words, field.id || field.getAttribute('aria-label') || '', value, end)
        .filter(m => field.maxLength < 0 || m.start + m.label.length + tail.length <= field.maxLength)
      if (!matches.length) return
      active = field
      field.setAttribute('aria-controls', menu.id)
      for (const {start, label} of matches) {
        const option = document.createElement('div')
        option.id = menu.id + '-' + menu.childElementCount
        option.setAttribute('role', 'option')
        option.className = 'cursor-pointer rounded px-3 py-2 hover:bg-accent aria-selected:bg-accent aria-selected:text-primary'
        option.textContent = label
        option.onmousedown = event => event.preventDefault()
        option.onpointerdown = event => event.preventDefault()
        option.onclick = () => {
          close()
          if (field.value !== value) return
          const prototype = field instanceof HTMLInputElement ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype
          Object.getOwnPropertyDescriptor(prototype, 'value')?.set?.call(field, value.slice(0,start) + label + tail)
          field.setSelectionRange(start + label.length, start + label.length)
          field.dispatchEvent(new Event('input', {bubbles: true}))
          close()
        }
        menu.append(option)
      }
      const rect = field.getBoundingClientRect()
      const above = innerHeight - rect.bottom < 215 && rect.top > innerHeight - rect.bottom
      const width = Math.min(Math.max(rect.width, 230), 440, innerWidth - 16)
      Object.assign(menu.style, {
        width: width + 'px', left: Math.max(8, Math.min(rect.left, innerWidth - width - 8)) + 'px',
        top: above ? 'auto' : rect.bottom + 4 + 'px', bottom: above ? innerHeight - rect.top + 4 + 'px' : 'auto',
        maxHeight: Math.min(210, (above ? rect.top : innerHeight - rect.bottom) - 10) + 'px',
      })
      const host = field.closest('[role="dialog"],[role="alertdialog"]') ?? document.body
      host.appendChild(menu)
      menu.showPopover?.()
    }

    function keys(event: KeyboardEvent) {
      if (!active || event.isComposing || event.target !== active) return
      if (event.key === 'Escape') close()
      else if (event.key === 'Enter' && index >= 0) (menu.children[index] as HTMLElement).click()
      else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        const count = menu.children.length
        index = event.key === 'ArrowDown' ? (index + 1) % count : (index <= 0 ? count : index) - 1
        Array.from(menu.children).forEach((el,i) => el.setAttribute('aria-selected', String(i === index)))
        active.setAttribute('aria-activedescendant', menu.children[index].id)
        menu.children[index].scrollIntoView({block:'nearest'})
      } else {
        if (['Tab','ArrowLeft','ArrowRight','Home','End','Enter'].includes(event.key)) close()
        return
      }
      event.preventDefault()
      event.stopImmediatePropagation()
    }
    const options = {signal:controller.signal, capture:true}
    window.addEventListener('keydown', keys, options)
    document.addEventListener('input', e => { if (!(e as InputEvent).isComposing) show(e.target) }, options)
    document.addEventListener('compositionend', e => show(e.target), options)
    document.addEventListener('focusout', close, options)
    document.addEventListener('pointerdown', e => { if (!menu.contains(e.target as Node)) close() }, options)
    window.addEventListener('resize', close, options)
    window.addEventListener('scroll', e => { if (e.target !== menu) close() }, options)
    fetch('/dictionaries.json', {signal:controller.signal}).then(res => res.json())
      .then(data => { words = data; show(document.activeElement) }).catch(() => {})
    return () => { controller.abort(); close() }
  }, [])
  return null
}
