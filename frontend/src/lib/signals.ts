export const decisions = {
  unknown: ['Не проверено', 'bg-secondary text-secondary-foreground'],
  investigate: ['Требует анализа', 'bg-yellow-500/15 text-yellow-800 dark:text-yellow-300'],
  confirmed: ['Подтверждено несколькими источниками', 'bg-orange-500/15 text-orange-800 dark:text-orange-300'],
  exploited: ['Эксплуатация подтверждена', 'bg-red-500/15 text-red-800 dark:text-red-300'],
  patched: ['Выпущено исправление', 'bg-green-500/15 text-green-800 dark:text-green-300'],
  refuted: ['Опровергнуто', 'bg-slate-500/15 text-slate-700 dark:text-slate-300'],
} as const
export type Decision = keyof typeof decisions
export function leadTime(start: string, publication?: string | null) {
  if (!publication) return ''
  const delta = Date.parse(publication) - Date.parse(start)
  if (!Number.isFinite(delta) || delta <= 0) return ''
  const minutes = Math.floor(delta / 60000)
  if (minutes < 1) return 'менее минуты'
  if (minutes < 60) return minutes + ' мин'
  return [Math.floor(minutes / 60) + ' ч', minutes % 60 ? minutes % 60 + ' мин' : ''].join(' ').trim()
}
