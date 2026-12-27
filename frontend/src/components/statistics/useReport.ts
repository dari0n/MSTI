import { useState, useEffect, useRef } from 'react'
import { api, errorMessage } from '@/lib/api'

export function useReport<T>(path: string, revision: number) {
  const [state, setState] = useState<{path:string; revision:number; data?:T; error?:string}>()
  const previous = useRef(revision)
  useEffect(() => {
    let live = true
    const timer = setTimeout(() => {
      const refresh = revision !== previous.current && path.startsWith('/analytics/heatmap?')
      previous.current = revision
      api.get<T>(refresh ? path + '&refresh=true' : path).then(data => { if (live) setState({path,revision,data}) })
        .catch(err => { if (live) setState({path,revision,error:errorMessage(err)}) })
    }, 180)
    return () => { live=false; clearTimeout(timer) }
  }, [path,revision])
  return state?.path === path && state.revision === revision ? state : undefined
}
