export const views = {
  all: 'Все записи',
  favorites: 'Избранное',
  changed: 'Есть изменения',
}
export type FeedView = keyof typeof views

export function parseView(value: unknown): FeedView {
  return value === 'favorites' || value === 'changed' ? value : 'all'
}

export function parseTags(value?: string | string[]) {
  const labels = new Map<string, string>()
  for (const raw of [value ?? []].flat()) {
    const label = raw.normalize('NFKC').trim().replace(/^#+/, '').trim().replace(/\s+/g, ' ')
    if (label.length <= 120 && /[\p{L}\p{N}]/u.test(label) && !/\p{C}/u.test(label)) {
      labels.set(label.toLowerCase(), label)
    }
    if (labels.size === 8) break
  }
  return [...labels.values()]
}

export function feedUrl(view: FeedView, text: string, tags: string[] = []) {
  const params = new URLSearchParams()
  if (view !== 'all') params.set('view', view)
  if (text.trim()) params.set('q', text.trim().slice(0, 200))
  for (const tag of parseTags(tags)) params.append('tag', tag)
  return '/vulnerabilities' + (params.size ? '?' + params : '')
}

export function parseSearch(raw: string) {
  for (const prefix of ['words:', '=', 'literal:']) {
    if (raw.startsWith(prefix) && raw.slice(prefix.length).trim()) {
      return { mode: prefix === 'literal:' ? '' : prefix, value: raw.slice(prefix.length) }
    }
  }
  return { mode: '', value: raw }
}

export function searchTerm(mode: string, value: string) {
  const clean = value.trim()
  const prefix = mode || (/^(words:|=|literal:)/.test(clean) ? 'literal:' : '')
  return clean ? prefix + clean : ''
}
