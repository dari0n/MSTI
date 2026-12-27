import { riskBand, riskLabels } from '@/lib/workspace'

export function RiskScore({score,vector,expanded=false}: {
  score:number|null; vector?:string|null; expanded?:boolean
}) {
  const band=riskBand(score)
  const name=riskLabels[band]
  const number=band==='none' ? null : score?.toFixed(1)
  return <span className="inline-flex max-w-full flex-col items-start gap-1" data-risk={band}>
    <span className="risk-badge" title={[name,vector].filter(Boolean).join(' · ')}>
      {number || name}
      {number && !expanded && <span className="sr-only"> · {name}</span>}
    </span>
    {expanded && number && <span className="risk-label">{name}</span>}
  </span>
}

export function Severity({level}: {level:string}) {
  const band=level==='INFORMATIONAL'?'zero':level.toLowerCase()
  return <span data-risk={band} className="risk-badge">{level}</span>
}
