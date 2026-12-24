import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

export const dynamic = 'force-static'

export function GET() {
  const directory = join(process.cwd(), 'dictionaries')
  const entries = readdirSync(directory).filter(file => file.endsWith('.txt')).sort().map(file => {
    const lines = readFileSync(join(directory, file), 'utf8').split(/\r?\n/)
      .map(line => line.trim()).filter(line => line && !line.startsWith('#'))
    return [file.slice(0, -4), lines]
  })
  return Response.json(Object.fromEntries(entries))
}
