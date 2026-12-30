'use client'

import { TelegramPreview } from './TelegramPreview'
import { Severity } from '@/components/Risk'
import { useEffect, useState } from 'react'
import { Check, ExternalLink, LoaderCircle, X } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { ReasonDialog } from '@/components/ReasonDialog'
import { formatDate, StatusBadge } from '@/components/StatusBadge'
import { api, errorMessage } from '@/lib/api'
import type { ModerationDetail, ModerationItem } from '@/types'

const reasonLabels: Record<string, string> = {
  APPROVAL_REQUIRED: 'Чат требует подтверждения',
  MISSING_CVSS: 'Нет официального CVSS',
  INVALID_CVSS: 'CVSS вне допустимого диапазона',
}

const historyLabels: Record<string, string> = {
  SUBMITTED: 'Добавлено в очередь',
  APPROVE: 'Одобрено',
  REJECT: 'Отклонено',
}

interface Props {
  item: ModerationItem | null
  canDecide: boolean
  onOpenChange: (open: boolean) => void
  onDecided: () => Promise<void>
}

export function ModerationReviewDialog({ item, canDecide, onOpenChange, onDecided }: Props) {
  const [expanded,setExpanded]=useState(false)
  const [detail, setDetail] = useState<ModerationDetail | null>(null)
  const [loading, setLoading] = useState(Boolean(item))
  const [error, setError] = useState('')
  const [action, setAction] = useState<'approve' | 'reject' | null>(null)

  useEffect(() => {
    if (!item) return
    let active = true
    api.get<ModerationDetail>(`/moderation/${item.id}`)
      .then((data) => { if (active) setDetail(data) })
      .catch((err) => { if (active) setError(errorMessage(err)) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [item])

  async function decide(reason: string) {
    if (!item || !action) return
    const version = detail?.resource_version ?? item.resource_version
    const result = await api.post<ModerationItem>(
      `/moderation/${item.id}/${action}`,
      { reason },
      { 'If-Match': `"${version}"` },
    )
    if (action === 'approve') {
      toast.success(`Публикация добавлена в очередь · ${result.publication_id}`)
    } else {
      toast.success('Материал отклонён без создания публикации')
    }
    onOpenChange(false)
    await onDecided()
  }

  const current = detail || item
  const text=current?.text || ''
  const long=text.length>620 || text.split('\n').length>18
  const preview=long && !expanded ? Array.from(text).slice(0,490).join('').split('\n').slice(0,12).join('\n').trimEnd()+'…' : text
  return <>
    <Dialog open={Boolean(item) && !action} onOpenChange={onOpenChange}>
      <DialogContent className="review-dialog sm:max-w-2xl">
        {current && <>
          <DialogHeader className="min-w-0 border-b px-5 py-4 pr-12 text-left">
            <DialogTitle className="flex flex-wrap items-center gap-2">
              <span className="mono">{current.subject}</span>
              {current.severity && <Severity level={current.severity}/>}
            </DialogTitle>
            <DialogDescription>{current.chat_title} · {formatDate(current.created_at)}</DialogDescription>
          </DialogHeader>
          <div className="review-scroll">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <StatusBadge status={current.status}/>
              <span className="text-muted-foreground">{current.status==='ARCHIVED'?'Канал перешёл на прямую отправку':reasonLabels[current.reason_code] || current.reason_code}</span>
            </div>
            <TelegramPreview title={current.chat_title} text={preview}/>
            {long && <button className="w-full rounded-lg bg-secondary p-3 text-sm font-medium" aria-expanded={expanded} onClick={()=>setExpanded(!expanded)}>
              {expanded?'Свернуть сообщение':'Показать сообщение целиком'}
            </button>}
            <details className="rounded-xl border px-4 text-sm">
              <summary className="cursor-pointer py-3 font-medium">Сведения и история · версия {current.vulnerability_revision}</summary>
              <div className="space-y-3 pb-4">
                <p>Telegram ID · {current.telegram_chat_id}</p>
                {current.matched_products.length>0 && <p>{current.matched_products.map(product=>[product.vendor,product.product].filter(Boolean).join(' / ')).join(', ')}</p>}
                {current.decision_reason && <p>{current.decision_reason}</p>}
                {current.publication_id && <a href="/chats" className="inline-flex items-center gap-1 text-primary">История доставки <ExternalLink size={15}/></a>}
                {detail?.history.map(entry=><div key={entry.id} className="border-t pt-2">
                  <div className="flex flex-wrap justify-between gap-2">
                    <span>{historyLabels[entry.action] || entry.action}</span>
                    <span className="text-muted-foreground">{formatDate(entry.created_at)}</span>
                  </div>
                  {entry.reason && entry.reason!==current.reason_code && <p>{reasonLabels[entry.reason] || entry.reason}</p>}
                </div>)}
              </div>
            </details>
            {loading && <LoaderCircle className="h-4 w-4 animate-spin"/>}
            {error && <p role="alert" className="text-sm text-[#f3a49e]">{error}</p>}
          </div>
          <DialogFooter className="review-actions">
            <Button className="review-close" type="button" variant="outline" onClick={() => onOpenChange(false)}>Закрыть</Button>
            {current.status === 'PENDING' && canDecide && <>
              <Button type="button" variant="destructive" onClick={() => setAction('reject')}><X className="mr-2 h-4 w-4" />Отклонить</Button>
              <Button type="button" onClick={() => setAction('approve')}><Check className="mr-2 h-4 w-4" />Одобрить</Button>
            </>}
          </DialogFooter>
        </>}
      </DialogContent>
    </Dialog>
    <ReasonDialog
      open={Boolean(action)}
      onOpenChange={(open) => !open && setAction(null)}
      title={action === 'approve' ? 'Одобрить публикацию?' : 'Отклонить публикацию?'}
      description={item ? `${item.subject} → ${item.chat_title}. ${action === 'approve' ? 'Перед отправкой система проверит разрешения и фильтры канала.' : 'Публикация не будет создана.'} Причина сохранится в истории и аудите.` : ''}
      confirmLabel={action === 'approve' ? 'Одобрить' : 'Отклонить'}
      destructive={action === 'reject'}
      onConfirm={decide}
    />
  </>
}
