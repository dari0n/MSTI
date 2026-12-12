'use client'

import { useEffect, useState } from 'react'
import { Plus, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import type { VendorProduct } from '@/types'

interface Props {
  value: VendorProduct[]
  onChange: (value: VendorProduct[]) => void
}

function identity(item: VendorProduct) {
  return `${item.vendor.toLowerCase()}\0${item.product.toLowerCase()}`
}

function label(item: VendorProduct) {
  if (item.vendor && !item.product) return `${item.vendor} / все продукты`
  return [item.vendor, item.product].filter(Boolean).join(' / ')
}

export function ProductFilterField({ value, onChange }: Props) {
  const [options, setOptions] = useState<VendorProduct[]>([])
  const [draftVendor, setDraftVendor] = useState('')
  const [draftProduct, setDraftProduct] = useState('')

  useEffect(() => {
    void api.get<VendorProduct[]>('/affected-products').then(setOptions).catch(() => setOptions([]))
  }, [])

  function add(item: VendorProduct) {
    if (!item.vendor.trim() && !item.product.trim()) return
    const normalized = { vendor: item.vendor.trim(), product: item.product.trim() }
    if (!value.some((current) => identity(current) === identity(normalized))) onChange([...value, normalized])
  }

  function addDraft() {
    add({ vendor: draftVendor, product: draftProduct })
    setDraftVendor('')
    setDraftProduct('')
  }

  return <fieldset className="min-w-0">
    <legend className="field-label">Фильтр Vendor / Product</legend>
    <p className="mb-3 text-[11px] leading-5 text-muted-foreground">Пустой список — все продукты. Выберите обнаруженную пару или добавьте собственное правило ниже. Фильтр применяется к intelligence-публикациям и не блокирует тестовые сообщения.</p>
    {value.length > 0 && <div className="mb-3 flex min-w-0 flex-wrap gap-2">{value.map((item) => <button type="button" key={identity(item)} onClick={() => onChange(value.filter((current) => identity(current) !== identity(item)))} className="inline-flex min-h-8 max-w-full items-center gap-1.5 rounded-md border border-primary/40 bg-primary/10 px-2.5 py-1.5 text-left text-[11px] text-primary" title="Удалить правило из фильтра"><span className="min-w-0 break-words">{label(item)}</span><X className="h-3 w-3 shrink-0" /></button>)}</div>}
    {options.length > 0 && <div className="mb-4 max-h-36 min-w-0 space-y-1 overflow-y-auto overflow-x-hidden rounded-md border border-border bg-card p-2"><div className="px-1 py-1 text-[10px] text-muted-foreground">Быстрый выбор · обнаружено источниками</div>{options.map((item) => {
      const selected = value.some((current) => identity(current) === identity(item))
      return <button type="button" key={identity(item)} disabled={selected} onClick={() => add(item)} className="flex min-h-8 w-full min-w-0 items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-[11px] text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground disabled:text-primary"><span className="min-w-0 flex-1 break-words">{label(item)}</span>{selected ? <span className="shrink-0 text-[9px]">ВЫБРАНО</span> : <Plus className="h-3 w-3 shrink-0" />}</button>
    })}</div>}
    <div className="min-w-0 rounded-md border border-border/70 bg-card/50 p-3">
      <div className="mb-3 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">Добавить вручную</div>
      <div className="grid min-w-0 gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)_auto] sm:items-end">
        <div className="min-w-0"><label htmlFor="filter-vendor" className="mb-1.5 block text-[11px] text-muted-foreground">Vendor</label><Input id="filter-vendor" value={draftVendor} onChange={(event) => setDraftVendor(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); addDraft() } }} placeholder="Например, Microsoft" className="h-10 min-w-0 bg-card text-xs" /></div>
        <div className="min-w-0"><label htmlFor="filter-product" className="mb-1.5 block text-[11px] text-muted-foreground">Product</label><Input id="filter-product" value={draftProduct} onChange={(event) => setDraftProduct(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); addDraft() } }} placeholder="Например, Exchange Server" className="h-10 min-w-0 bg-card text-xs" /></div>
        <Button type="button" variant="outline" disabled={!draftVendor.trim() && !draftProduct.trim()} onClick={addDraft} className="h-10">Добавить</Button>
      </div>
      <p className="mt-2 text-[11px] leading-5 text-muted-foreground">Только Vendor — все его продукты. Только Product — этот продукт любого вендора. Оба поля — точная пара.</p>
    </div>
  </fieldset>
}
