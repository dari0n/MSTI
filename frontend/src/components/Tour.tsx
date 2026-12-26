'use client'

import { useEffect, useRef, useState } from 'react'
import { usePathname, useRouter } from 'next/navigation'
import { Sparkles } from 'lucide-react'
import { tourSteps, positionCard } from '@/lib/tour'
import { Button } from '@/components/ui/button'

export function Tour({storage,permissions}:{storage:string;permissions:string[]}) {
  const router=useRouter()
  const path=usePathname()
  const start=useRef('')
  const savedScroll=useRef(0)
  const [index,setIndex]=useState(-2)
  const dialog=useRef<HTMLDialogElement>(null)
  const card=useRef<HTMLDivElement>(null)
  const ring=useRef<HTMLDivElement>(null)
  const steps=tourSteps(permissions)
  const step=steps[index]
  const target=step?.target
  const route=step?.route
  const key=storage+'welcome'
  const open=index>=-1
  useEffect(()=>{
    function begin(){
      start.current=location.pathname+location.search+location.hash
      savedScroll.current=window.scrollY
      document.documentElement.dataset.touring='true'
      setIndex(-1)
    }
    const timer=setTimeout(()=>{
      try { if(!localStorage.getItem(key))begin() } catch { begin() }
    },250)
    window.addEventListener('msti:tour',begin)
    return ()=>{
      clearTimeout(timer)
      window.removeEventListener('msti:tour',begin)
      delete document.documentElement.dataset.touring
    }
  },[key])
  useEffect(()=>{
    if(!open)return
    const node=dialog.current!
    node.showModal()
    const old=document.body.style.overflow
    document.body.style.overflow='hidden'
    return ()=>{node.close();document.body.style.overflow=old}
  },[open])
  useEffect(()=>{
    if(!open)return
    const panel=card.current!, frame=ring.current!
    panel.removeAttribute('style')
    frame.hidden=true
    panel.scrollTop=0
    panel.focus({preventScroll:true})
    if(!target)return
    if(route&&route!==path){router.replace(route,{scroll:false});return}
    let id=0,attempt=0
    function locate(){
      const el=document.querySelector<HTMLElement>('[data-tour="'+target+'"]')
      if(!el||!el.offsetWidth){
        if(attempt++<90)id=requestAnimationFrame(locate)
        return
      }
      const w=window.innerWidth,h=window.innerHeight
      let rect=el.getBoundingClientRect()
      if(rect.top<10||rect.bottom>h-10||Math.max(rect.top,h-rect.bottom)<230){
        el.scrollIntoView({block:'start',behavior:'instant'})
        rect=el.getBoundingClientRect()
      }
      const box={left:Math.max(5,rect.left-5),right:Math.min(w-5,rect.right+5),top:Math.max(5,rect.top-5),bottom:Math.min(h-5,rect.bottom+5)}
      const pos=positionCard(w,h,box,panel.scrollHeight+2)
      if(pos.maxHeight<95){frame.hidden=true;panel.removeAttribute('style');return}
      Object.assign(frame.style,{left:box.left+'px',top:box.top+'px',width:box.right-box.left+'px',height:box.bottom-box.top+'px'})
      Object.assign(panel.style,{left:pos.left+'px',top:pos.top+'px',width:pos.width+'px',maxHeight:pos.maxHeight+'px',transform:'none'})
      frame.hidden=false
    }
    id=requestAnimationFrame(locate)
    const observer=new ResizeObserver(()=>{cancelAnimationFrame(id);id=requestAnimationFrame(locate)})
    observer.observe(document.body)
    window.addEventListener('resize',locate)
    return ()=>{observer.disconnect();cancelAnimationFrame(id);window.removeEventListener('resize',locate)}
  },[open,target,route,path,router])
  function finish(){
    try { localStorage.setItem(key,'done') } catch { /* Optional storage */ }
    setIndex(-2)
    if(start.current!==location.pathname+location.search+location.hash)router.replace(start.current,{scroll:false})
    delete document.documentElement.dataset.touring
    requestAnimationFrame(()=>window.scrollTo(0,savedScroll.current))
  }
  if(!open)return null
  return <dialog ref={dialog} className="msti-tour" aria-labelledby="tour-title" role="dialog" onCancel={e=>{e.preventDefault();finish()}}
    onKeyDown={e=>{
      if(e.key==='ArrowRight'&&index<steps.length-1)setIndex(index+1)
      if(e.key==='ArrowLeft'&&index>=0)setIndex(index-1)
    }}>
    <div hidden ref={ring} className="tour-ring" />
    <div ref={card} tabIndex={-1} className="tour-card rounded-2xl border bg-card p-5 text-foreground shadow-2xl outline-none">
      <div className="mb-4 flex items-center justify-between">
        <span className="flex items-center gap-2 text-xs font-semibold tracking-widest text-primary"><Sparkles size={16}/> MSTI</span>
        <button className="text-xs text-muted-foreground hover:underline" onClick={finish}>Пропустить</button>
      </div>
      <div aria-live="polite">
        <h2 id="tour-title" className="text-xl font-bold tracking-tight">{step?.title||'Давайте знакомиться!'}</h2>
        <p className="mt-2 text-sm leading-6 text-muted-foreground">{step?.text||'Это займёт 5 минут. Покажем, где искать уязвимости и как настроить рабочее пространство.'}</p>
      </div>
      <div className="mt-5 flex items-center gap-2">
        {step&&<button className="text-sm" onClick={()=>setIndex(index-1)}>Назад</button>}
        {step&&<span className="ml-auto text-xs text-muted-foreground">{index+1} из {steps.length}</span>}
        <Button className={step?'ml-2':'w-full'} onClick={()=>index===steps.length-1?finish():setIndex(index+1)}>
          {!step?'Начать экскурсию':index===steps.length-1?'Готово':'Далее →'}
        </Button>
      </div>
      {step&&<div className="mt-4 flex gap-1">{steps.map((s,i)=><span key={s.target} className={'h-1 flex-1 rounded-full '+(i<=index?'bg-primary':'bg-secondary')}/>)}</div>}
    </div>
  </dialog>
}
