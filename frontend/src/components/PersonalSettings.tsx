'use client'

import { Appearance } from '@/components/Appearance'
import { TagColors } from '@/components/DisplaySettings'
import { useWorkspace } from '@/components/Workspace'
import { defaults, shortcuts, type Shortcut } from '@/lib/workspace'
import SettingsPage from '@/views/SettingsPage'
import { useAuth } from '@/hooks/useAuth'

const toggles = {
  notify:'Уведомлять о новых записях каждые 15 секунд',
  resume:'Запоминать раздел, фильтры и последнюю карточку',
  panel:'Открывать карточку справа', compact:'Компактные строки ленты',
  summaries:'Показывать описание под номером CVE',wide:'Использовать всю ширину экрана',
  motion:'Анимация интерфейса',keys:'Горячие клавиши ленты',
}
const select='rounded-md border bg-card px-3 py-2 text-sm'
export default function PersonalSettings(){
  const {prefs,change}=useWorkspace()
  const {user}=useAuth()
  return <div className="personal-settings max-w-4xl space-y-5">
    <section className="panel space-y-5 p-5 text-sm">
      <div data-tour="preferences"><h2 className="font-semibold">Рабочее пространство</h2>
        <p className="mt-1 text-xs text-muted-foreground">Настройки сохраняются для вашей учётной записи в этом браузере.</p>
      </div>
      <div className="flex flex-wrap gap-5">
        <label>Тема <select className={select} value={prefs.theme} onChange={e=>change({theme:e.target.value as typeof prefs.theme})}>
          <option value="dark">Тёмная</option><option value="light">Светлая</option><option value="system">Как в системе</option>
        </select></label>
        <label>Строк на странице <select className={select} value={prefs.size} onChange={e=>change({size:Number(e.target.value)})}>
          {[25,50,100].map(n=><option key={n}>{n}</option>)}
        </select></label>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">{(Object.keys(toggles) as (keyof typeof toggles)[]).map(k=>
        <label key={k} className="flex items-center gap-2"><input type="checkbox" checked={prefs[k]} onChange={e=>change({[k]:e.target.checked})} />{toggles[k]}</label>)}</div>
      <p className="text-xs leading-5 text-muted-foreground">При возвращении новые записи видны сверху. К последней выбранной можно перейти по кнопке. Отключение запоминания удалит сохранённую позицию и запрос.</p>
    </section>
    <Appearance />
    <TagColors />
    <section className="panel space-y-4 p-5 text-sm">
      <h2 className="font-semibold">Горячие клавиши</h2>
      <p className="text-xs text-muted-foreground">По физическим клавишам, включая русскую раскладку. При вводе текста сочетания ленты отключены. Ctrl / ⌘ + K открывает быстрый поиск, Esc закрывает карточку.</p>
      <div className="grid gap-3 sm:grid-cols-2">{(Object.keys(shortcuts) as Shortcut[]).map(k=>
        <label key={k} className="flex items-center justify-between gap-3 rounded-md bg-secondary/40 p-2">{shortcuts[k]}
          <select disabled={!prefs.keys} className={select} value={prefs.bindings[k]} onChange={e=>change({bindings:{...prefs.bindings,[k]:e.target.value}})}>
            {[...'ABCDEFGHIJKLMNOPQRSTUVWXYZ/'].map(c=>{
              const code=c==='/'?'Slash':'Key'+c
              return <option key={code} value={code} disabled={code!==prefs.bindings[k]&&Object.values(prefs.bindings).includes(code)}>{c}</option>
            })}
          </select>
        </label>)}</div>
      <button className="text-primary" onClick={()=>change({bindings:defaults.bindings})}>Вернуть стандартные клавиши</button>
    </section>
    {user?.permissions.includes('settings:read') && <SettingsPage />}
  </div>
}
