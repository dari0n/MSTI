import { boldLength } from '@/lib/telegram'

export function TelegramPreview({text,title='MSTI',time}:{text:string;title?:string;time?:string}) {
  return <div className="mt-2 max-h-80 overflow-auto rounded-xl bg-gradient-to-br from-emerald-200 to-sky-200 p-3 dark:from-slate-800 dark:to-cyan-950">
    <article className="max-w-md rounded-2xl rounded-bl-sm bg-white px-4 py-3 text-[13px] leading-5 text-slate-900 shadow-sm dark:bg-slate-900 dark:text-slate-100">
      <header className="mb-1 truncate font-semibold text-sky-700 dark:text-sky-300">{title}</header>
      <div className="whitespace-pre-wrap [overflow-wrap:anywhere]">{text.split('\n').map((line,i)=>{
        const end=boldLength(line,i)
        return <span key={i}>{i>0&&'\n'}<strong>{line.slice(0,end)}</strong>{line.slice(end)}</span>
      })}</div>
      <footer className="mt-1 text-right text-[11px] text-slate-500 dark:text-slate-400">{time||'Предпросмотр'} · MarkdownV2</footer>
    </article>
  </div>
}
