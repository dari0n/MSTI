export type Citation = { kind: string; url: string; published_at?: string | null }

export function citationTarget(raw?: string | null) {
  if (!raw || raw.length > 2048 || /[\s\\\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(raw)
    || [...raw].some(c => c.charCodeAt(0) < 32)
    || !/^https?:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\.?(?::[0-9]+)?(?:[/?#]|$)/i.test(raw)) return null
  try {
    const url = new URL(raw)
    if (url.port === '0') return null
    const host = url.hostname.replace(/\.$/, '')
    return { host, onion: host.endsWith('.onion'), href: url.href }
  } catch { return null }
}
