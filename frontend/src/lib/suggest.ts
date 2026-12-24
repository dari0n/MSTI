export type Words = Record<string, string[]>
const topics: Record<string, string[]> = {
  'filter-vendor': ['vendors'], 'filter-product': ['mail', 'platforms'],
  timezone: ['timezones'], 'source-name': ['sources'], 'chat-title': ['teams'],
  reason: ['actions'], 'mfa-reason': ['actions'], 'Поиск по инструкции': ['navigation'],
  'Раздел или CVE': ['navigation', 'sources'], 'Поиск чатов': ['teams'],
  'Поиск пользователей': ['teams'], 'Общий тег': ['mail', 'components', 'protocols', 'classes'],
}
const excluded = new Set(['code','enrollment-code','source-api-key','source-github-token','source-allowed-hosts','source-cves','source-github-cve'])

export function allowed(field: HTMLInputElement | HTMLTextAreaElement) {
  return ['textarea', 'search', 'text'].includes(field.type) && !excluded.has(field.id)
    && !field.disabled && !field.readOnly && !('list' in field && field.list)
    && !['one-time-code', 'off', 'current-password', 'new-password'].includes(field.autocomplete)
    && !/password|secret|token|api-key|otp/i.test(field.id + ' ' + field.name)
}

export function suggest(words: Words, field: string, text: string, end: number) {
  const prefix = text.slice(0, end).toLowerCase()
  const preferred = topics[field] ?? []
  const groups = field === 'timezone' ? preferred : [...new Set([...preferred, ...Object.keys(words)])]
  const matches = new Map<string, { label: string; start: number; rank: number }>()
  const starts = [...prefix.matchAll(/(?:^|[\s,;:#(])(?=\S)/gu)].map(m => m.index + m[0].length)
    .filter(i => end - i >= 2 && end - i <= 100)
  for (const start of starts) {
    const fragment = prefix.slice(start)
    for (const group of groups) {
      for (const label of words[group] ?? []) {
        const key = label.toLowerCase()
        if (key.startsWith(fragment) && key !== fragment && !matches.has(key)) {
          matches.set(key, {label, start, rank: start * 2 + Number(!preferred.includes(group))})
        }
      }
    }
  }
  return [...matches.values()].sort((a,b) => a.rank - b.rank || a.label.length - b.label.length).slice(0,5)
}
