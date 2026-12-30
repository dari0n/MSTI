import { Badge } from '@/components/ui/badge'

const labels: Record<string, string> = {
  CANCELLED: 'Отменено', UNKNOWN: 'Нужно проверить', SENT: 'Отправлено', PENDING: 'В очереди', RETRY_SCHEDULED: 'Повтор', SENDING: 'Отправка',
  FAILED: 'Ошибка', BLOCKED: 'Заблокировано', ENABLED: 'Разрешён', DISABLED: 'Отключён',
  QUEUED: 'В очереди', RUNNING: 'Выполняется', SUCCEEDED: 'Завершено',
  HEALTHY: 'Работает', ERROR: 'Ошибка', NEVER_RUN: 'Не запускался',
  ARCHIVED: 'Архив', APPROVED: 'Одобрено', REJECTED: 'Отклонено',
}

export function StatusBadge({ status }: { status: string }) {
  const good = ['SENT', 'ENABLED', 'SUCCEEDED', 'APPROVED'].includes(status)
  const bad = ['FAILED', 'UNKNOWN', 'BLOCKED', 'REJECTED'].includes(status)
  return <Badge variant="outline" className={`gap-2 border-transparent px-2.5 py-1 text-[11px] font-medium ${good ? 'bg-primary/10 text-primary' : bad ? 'bg-destructive/10 text-[#f3a49e]' : 'bg-secondary text-muted-foreground'}`}><span className="status-dot" />{labels[status] || status}</Badge>
}

export function formatDate(value: string | null) {
  if (!value) return '—'
  // SQLite supplies naive UTC timestamps. Keep explicit offsets and calendar dates intact.
  const timestamp = /^\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?$/.test(value) ? value+'Z' : value
  if (!Number.isFinite(Date.parse(timestamp))) return '—'
  return new Intl.DateTimeFormat('ru-RU', { dateStyle: 'short', timeStyle: 'medium' }).format(new Date(timestamp))
}
