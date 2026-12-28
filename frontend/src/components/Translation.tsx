import { useCallback, useEffect, useState } from 'react'

type TranslatorAPI = {
  create(pair:{sourceLanguage:string;targetLanguage:string}):Promise<{translate:(s:string)=>Promise<string>;destroy:()=>void}>
}

export function Translation({text}:{text:string}) {
  const [translated,setTranslated]=useState('')
  const [showOriginal,setShowOriginal]=useState(false)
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
    <p className="whitespace-pre-wrap text-sm leading-6">{translated&&!showOriginal?translated:text}</p>
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
      <button type="button" disabled={busy} className="text-primary hover:underline" onClick={()=>translated?setShowOriginal(!showOriginal):void translate()}>
        {busy?'Перевод…':translated?(showOriginal?'Показать перевод':'Показать оригинал'):'Перевести EN → RU'}</button>
      <label className="flex items-center gap-2"><input type="checkbox" checked={auto} onChange={e=>{
        setAuto(e.target.checked)
        try { localStorage.setItem('msti.auto.en.ru',e.target.checked?'on':'off') } catch { setMessage('Настройка недоступна в этом браузере.') }
        if (e.target.checked&&!busy&&!translated) void translate()
      }} />Автоперевод в этом браузере</label>
    </div>
    {message && <p role="status" className="text-muted-foreground">{message}</p>}
    {translated&&!showOriginal && <p className="text-muted-foreground">Машинный перевод</p>}
  </div>
}
