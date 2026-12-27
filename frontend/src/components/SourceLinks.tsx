'use client'

import { Copy, ExternalLink } from 'lucide-react'
import { toast } from 'sonner'
import { citationTarget, type Citation } from '@/lib/references'
import { formatDate } from '@/components/StatusBadge'

export function SourceLinks({links = [], kinds = [], compact = false}: {
  links?: Citation[]
  kinds?: string[]
  compact?: boolean
}) {
  const valid = links.flatMap(link => {
    const target = citationTarget(link.url)
    return target ? [{link, target}] : []
  })
  const missing = kinds.filter(kind => !valid.some(row => row.link.kind === kind))
  if (!valid.length && !missing.length) return null
  return <div className="flex flex-wrap gap-2 text-xs">
    {valid.map(({link, target}, i) => <div key={i} className="max-w-full break-all">
      {target.onion ? <div className="rounded border border-current/30 p-1 text-violet-700 dark:text-violet-300">
        <button type="button" className="text-left hover:underline" title="Скопировать для Tor Browser"
          onClick={async () => {
            try { await navigator.clipboard.writeText(link.url); toast.success('Адрес скопирован для Tor Browser') }
            catch { toast.error('Выделите и скопируйте адрес вручную') }
          }}>{link.kind} · 🧅 Onion-ссылка <Copy className="inline size-3" /></button>
        <div className="select-all font-mono text-[10px]">{link.url}</div>
      </div> : <a className="text-primary hover:underline" title={target.href} href={target.href}
        target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer">
        {link.kind}{!compact && ' · ' + target.host} <ExternalLink className="inline size-3" />
      </a>}
      {!compact && link.published_at && <time className="block text-muted-foreground" dateTime={link.published_at}>{formatDate(link.published_at)}</time>}
    </div>)}
    {missing.map(kind => <span key={kind} title="Ссылка отсутствует" className="text-muted-foreground">{kind}</span>)}
  </div>
}
