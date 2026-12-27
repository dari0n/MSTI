'use client'

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { useRouter, usePathname } from 'next/navigation'
import { Tour } from '@/components/Tour'
import { Toaster, toast } from 'sonner'
import { useAuth } from '@/hooks/useAuth'
import { availableSections } from '@/lib/sections'
import { defaults, readPreferences, restoreUrl, type Preferences } from '@/lib/workspace'

type WorkspaceState = { prefs:Preferences; change:(value:Partial<Preferences>)=>void; storage:string }
const WorkspaceContext=createContext<WorkspaceState>({prefs:defaults,change:()=>{},storage:''})
export const useWorkspace=()=>useContext(WorkspaceContext)

export function stored(key:string) {
  try { return localStorage.getItem(key) } catch { return null }
}

export function Workspace({children}:{children:ReactNode}) {
  const {user}=useAuth()
  const storage=user?'msti.9.'+encodeURIComponent(user.id||user.email)+'.':''
  return <Session key={storage} storage={storage}>{children}</Session>
}

function Session({children,storage}:{children:ReactNode;storage:string}) {
  const {user}=useAuth()
  const [prefs,setPrefs]=useState(()=>readPreferences(storage?stored(storage+'prefs'):null))
  const path=usePathname()
  const router=useRouter()
  const first=useRef(true)
  function change(value:Partial<Preferences>) {
    const next={...prefs,...value}
    setPrefs(next)
    try {
      localStorage.setItem(storage+'prefs',JSON.stringify(next))
      if(!next.resume) for(const k of ['route','feed']) localStorage.removeItem(storage+k)
    } catch { toast.error('Браузер не разрешил сохранить настройки') }
  }
  useEffect(()=>{
    const root=document.documentElement
    const system=window.matchMedia('(prefers-color-scheme: light)')
    function apply() {
      const light=prefs.theme==='light'||(prefs.theme==='system'&&system.matches)
      root.dataset.theme=light?'light':'dark'
      root.dataset.skin=prefs.style
      root.dataset.riskStyle=prefs.riskStyle
      root.classList.toggle('dark',!light)
      root.dataset.motion=prefs.motion?'on':'off'
      root.dataset.wide=String(prefs.wide)
      document.querySelector('meta[name="theme-color"]')?.setAttribute('content',light?'#f4f6f8':'#0d1014')
    }
    apply()
    system.addEventListener('change',apply)
    return ()=>system.removeEventListener('change',apply)
  },[prefs])
  useEffect(()=>{
    if(!user||!storage||path==='/login') return
    const routes=availableSections(user.permissions).map(s=>s.to)
    const initial=first.current
    if(!prefs.resume) { first.current=false; return }
    if(initial && path==='/' && !location.search && !location.hash) {
      const last=restoreUrl(stored(storage+'route')||'/',routes)
      if(last!=='/') { router.replace(last); return }
    }
    first.current=false
    function remember() {
      if(document.documentElement.dataset.touring||location.pathname!==path||!routes.includes(path)) return
      try { localStorage.setItem(storage+'route',restoreUrl(location.pathname+location.search,routes)) } catch { /* Storage unavailable. */ }
    }
    remember()
    window.addEventListener('pagehide',remember)
    document.addEventListener('visibilitychange',remember)
    return ()=>{
      window.removeEventListener('pagehide',remember)
      document.removeEventListener('visibilitychange',remember)
    }
  },[user,storage,path,prefs.resume,router])
  return <WorkspaceContext.Provider value={{prefs,change,storage}}>{children}
    {user&&path!=="/login"&&<Tour permissions={user.permissions} storage={storage}/>}
    <Toaster theme={prefs.theme} position="bottom-right" closeButton />
  </WorkspaceContext.Provider>
}
