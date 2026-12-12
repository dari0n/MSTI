'use client'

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
      toast.success(`Уведомление одобрено и добавлено в outbox: ${result.publication_id}`)
    } else {
      toast.success('Материал отклонён без создания публикации')
    }
    onOpenChange(false)
    await onDecided()
  }

  const current = detail || item
  return <>
    <Dialog open={Boolean(item) && !action} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90dvh] overflow-y-auto border-border bg-popover sm:max-w-3xl">
        {current && <>
          <DialogHeader>
            <DialogTitle className="pr-8">{current.subject} · revision {current.vulnerability_revision}</DialogTitle>
            <DialogDescription className="text-muted-foreground">{current.title}</DialogDescription>
          </DialogHeader>
          <div className="space-y-5 py-4">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={current.status} />
              <span className="rounded-md border border-border bg-secondary/50 px-2.5 py-1 text-[11px] text-muted-foreground">{reasonLabels[current.reason_code] || current.reason_code}</span>
              {current.severity ? <span className="rounded-md bg-secondary px-2.5 py-1 text-[11px] font-medium">{current.severity}</span> : <span className="rounded-md bg-secondary px-2.5 py-1 text-[11px] text-[#dfc77c]">Severity не назначен</span>}
            </div>
            {current.reason_code === 'MISSING_CVSS' && <div className="rounded-md border border-[#dfc77c]/30 bg-[#dfc77c]/[.06] p-3 text-xs leading-5 text-[#dfc77c]">Автоматический severity-фильтр не применялся. Одобрение означает ручное решение опубликовать запись без официального CVSS.</div>}
            <div className="grid gap-3 text-xs sm:grid-cols-2">
              <div className="rounded-md border border-border p-3"><div className="mb-1 text-muted-foreground">Чат получатель</div><div className="font-medium">{current.chat_title}</div><div className="mono mt-1 text-[11px] text-muted-foreground">{current.telegram_chat_id}</div></div>
              <div className="rounded-md border border-border p-3"><div className="mb-1 text-muted-foreground">Добавлено</div><div>{formatDate(current.created_at)}</div><div className="mt-1 text-muted-foreground">Версия записи: {current.resource_version}</div></div>
            </div>
            <div><h3 className="field-label">Совпавшие продукты</h3>{current.matched_products.length ? <div className="flex flex-wrap gap-2">{current.matched_products.map((product) => <span key={`${product.vendor}/${product.product}`} className="rounded-md border border-border bg-card px-2.5 py-1.5 text-xs">{[product.vendor, product.product].filter(Boolean).join(' / ')}</span>)}</div> : <p className="text-xs text-muted-foreground">Продукты источником не указаны.</p>}</div>
            <div><h3 className="field-label">Текст, который будет отправлен</h3><pre className="max-h-80 overflow-y-auto whitespace-pre-wrap break-words rounded-md border border-border bg-card p-4 font-sans text-xs leading-6 text-foreground">{current.text}</pre></div>
            {current.decision_reason && <div className="rounded-md border border-border p-3 text-xs"><span className="text-muted-foreground">Причина решения: </span>{current.decision_reason}</div>}
            {current.publication_id && <a href={`/chats`} className="inline-flex items-center gap-1 text-xs text-primary hover:underline">Outbox publication: {current.publication_id}<ExternalLink className="h-3 w-3" /></a>}
            {loading && <div className="flex items-center gap-2 text-xs text-muted-foreground"><LoaderCircle className="h-4 w-4 animate-spin" />Загрузка истории…</div>}
            {error && <p role="alert" className="text-sm text-[#f3a49e]">{error}</p>}
            {detail?.history.length ? <div><h3 className="field-label">История решений</h3><div className="space-y-2">{detail.history.map((entry) => <div key={entry.id} className="rounded-md border border-border px-3 py-2 text-xs"><div className="flex flex-wrap justify-between gap-2"><span className="font-medium">{historyLabels[entry.action] || entry.action}</span><span className="text-muted-foreground">{formatDate(entry.created_at)}</span></div>{entry.reason && <p className="mt-1 text-muted-foreground">{entry.reason}</p>}</div>)}</div></div> : null}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>Закрыть</Button>
            {current.status === 'PENDING' && canDecide && <>
              <Button type="button" variant="destructive" onClick={() => setAction('reject')}><X className="mr-2 h-4 w-4" />Отклонить</Button>
              <Button type="button" onClick={() => setAction('approve')}><Check className="mr-2 h-4 w-4" />Одобрить публикацию</Button>
            </>}
          </DialogFooter>
        </>}
      </DialogContent>
    </Dialog>
    <ReasonDialog
      open={Boolean(action)}
      onOpenChange={(open) => !open && setAction(null)}
      title={action === 'approve' ? 'Одобрить intelligence-уведомление?' : 'Отклонить intelligence-уведомление?'}
      description={item ? `${item.subject} → ${item.chat_title}. ${action === 'approve' ? 'Перед созданием outbox повторно проверяются whitelist, kill switch и текущие фильтры чата.' : 'Публикация не будет создана.'} Причина сохранится в истории и аудите.` : ''}
      confirmLabel={action === 'approve' ? 'Одобрить' : 'Отклонить'}
      destructive={action === 'reject'}
      onConfirm={decide}
    />
  </>
}
