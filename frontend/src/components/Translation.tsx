import { useCallback, useEffect, useState } from 'react'

type TranslatorAPI = {
  create(pair:{sourceLanguage:string;targetLanguage:string}):Promise<{translate:(s:string)=>Promise<string>;destroy:()=>void}>
}

export function Translation({text}:{text:string}) {
  const [translated,setTranslated]=useState('')
  const [busy,setBusy]=useState(false)
  const [message,setMessage]=useState('')
  const [auto,setAuto]=useState(false)
  const translate=useCallback(async()=>{
    const engine=(window as Window & {Translator?:TranslatorAPI}).Translator
    if (!engine) { setMessage('В этом браузере нет встроенного переводчика. Доступен оригинал.'); return }
    setBusy(true)
    setMessage('')
    try {
      const model=await engine.create({sourceLanguage:'en',targetLanguage:'ru'})
      try { setTranslated(await model.translate(text)) }
      finally { model.destroy() }
    } catch { setMessage('Перевод EN → RU недоступен. Проверьте языковой пакет браузера.') }
    finally { setBusy(false) }
  },[text])
  useEffect(()=>{
    const timer=setTimeout(()=>{
      try {
        if (localStorage.getItem('msti.auto.en.ru')==='on') { setAuto(true); void translate() }
      } catch { /* Storage is optional. */ }
    },0)
    return ()=>clearTimeout(timer)
  },[translate])
  return <div className="space-y-2 text-xs">
    <div className="flex flex-wrap items-center gap-4">
      <button type="button" disabled={busy} className="text-primary hover:underline" onClick={()=>void translate()}>
        {busy?'Перевод…':'Перевести EN → RU'}</button>
      <label className="flex items-center gap-2"><input type="checkbox" checked={auto} onChange={e=>{
        setAuto(e.target.checked)
        try { localStorage.setItem('msti.auto.en.ru',e.target.checked?'on':'off') } catch { setMessage('Настройка недоступна в этом браузере.') }
        if (e.target.checked&&!busy&&!translated) void translate()
      }} />Автоперевод в этом браузере</label>
    </div>
    {message && <p role="status" className="text-muted-foreground">{message}</p>}
    {translated && <div className="whitespace-pre-wrap rounded-lg bg-secondary/50 p-3 text-sm leading-6"><p className="text-xs text-primary">Машинный перевод</p>{translated}</div>}
  </div>
}
