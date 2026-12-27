import { boldLength } from '@/lib/telegram'

function body(line:string) {
  return line.split(/(https?:\/\/[^\s]+)/gi).map((part,i)=>
    i%2 ? <span key={i} className="tg-link">{part}</span> : part)
}

export function TelegramPreview({text,title='MSTI',time,wall='night'}:{
  text:string;title?:string;time?:string;wall?:string
}) {
  const blocks:string[][]=[]
  for(const line of text.split('\n')){
    const previous=blocks.at(-1)
    if(line.startsWith('🔵 ') && previous?.[0].startsWith('🔵 ')) previous.push(line)
    else blocks.push([line])
  }
  return <div className="tg-wall" data-wall={wall}>
    <article className="tg-message">
      <header className="mb-1 font-semibold">{title}</header>
      {blocks.map(([line,...rest],i)=>{
        if(i && line.startsWith('🔵 ')) return <blockquote key={i}>{body([line,...rest].join('\n'))}</blockquote>
        const end=boldLength(line,i)
        return <div key={i}>{line?<><strong>{line.slice(0,end)}</strong>{body(line.slice(end))}</>:<div className="h-3"/>}</div>
      })}
      <footer className="mt-1 text-right text-xs opacity-70">{time||'Предпросмотр'} · MarkdownV2</footer>
    </article>
  </div>
}
