export const views = {
  all: 'Все записи',
  favorites: 'Избранное',
  changed: 'Есть изменения',
}
export type FeedView = keyof typeof views

export function parseView(value: unknown): FeedView {
  return value === 'favorites' || value === 'changed' ? value : 'all'
}

export function feedUrl(view: FeedView, text: string) {
  const params = new URLSearchParams()
  if (view !== 'all') params.set('view', view)
  if (text.trim()) params.set('q', text.trim().slice(0, 200))
  return '/vulnerabilities' + (params.size ? '?' + params : '')
}
