import { Server, Radar, ChartColumn, BookOpen, Bug, ClipboardCheck, FileClock, Inbox, LayoutDashboard, Rss, Send, Settings, UsersRound, type LucideIcon } from 'lucide-react'

export type Section = {
  to: string
  group: string
  label: string
  icon: LucideIcon
  permission?: string
  title?: string
  description: string
  keywords?: string
}

// Order and grouping apply to desktop, mobile, quick search and page headers.
export const sections: Section[] = [
  { to: '/', group: 'Аналитика', label: 'Обзор', title: 'Обзор системы', icon: LayoutDashboard, permission: 'dashboard:read', description: 'Сбор данных, очередь проверки и доставка сообщений' },
  { to: '/vulnerabilities', group: 'Аналитика', label: 'Уязвимости', icon: Bug, permission: 'vulnerability:read', description: 'CVE, бюллетени, оценки CVSS и затронутые версии' },
  { to: '/statistics', group: 'Аналитика', label: 'Статистика', icon: ChartColumn, permission: 'vulnerability:read', description: 'Динамика новых карточек и качество сбора', keywords: 'тепловая карта график качество источников CVSS' },
  { to: '/signals', group: 'Аналитика', label: 'Ранние сигналы', icon: Radar, permission: 'source:write', description: 'Сопоставление отчётов с бюллетенями и решения аналитиков', keywords: 'early warning до CVE исправления' },
  { to: '/stix', group: 'Аналитика', label: 'Отчёты STIX', icon: Inbox, permission: 'source:write', description: 'Импорт файлов и проверка совпадений с локальной базой', keywords: 'json bundle kev' },
  { to: '/moderation', group: 'Публикации', label: 'Модерация', icon: ClipboardCheck, permission: 'moderation:read', description: 'Проверка уведомлений до отправки в Telegram', keywords: 'очередь согласование' },
  { to: '/chats', group: 'Публикации', label: 'Telegram-чаты', icon: Send, permission: 'telegram:read', description: 'Получатели, фильтры и история доставки', keywords: 'телеграм' },
  { to: '/sources', group: 'Управление', label: 'Источники', icon: Rss, permission: 'source:read', description: 'Подключение источников, расписание и история загрузок', keywords: 'rss nvd cisa osv red hat github' },
  { to: '/users', group: 'Управление', label: 'Пользователи', icon: UsersRound, permission: 'user:read', description: 'Учётные записи и права доступа' },
  { to: '/server', group: 'Управление', label: 'Состояние сервера', icon: Server, permission: 'settings:read', description: 'Ресурсы, обработчики и доставка в Telegram', keywords: 'VPS Redis Celery очередь нагрузка диск память' },
  { to: '/audit', group: 'Управление', label: 'Аудит', title: 'Журнал аудита', icon: FileClock, permission: 'audit:read', description: 'История действий пользователей и системы' },
  { to: '/settings', group: 'Управление', label: 'Настройки', icon: Settings, description: 'Оформление, клавиши, состояние и параметры платформы', keywords: 'mfa тема хоткеи светлая тёмная' },
  { to: '/help', group: 'Помощь', label: 'Инструкция', icon: BookOpen, description: 'Пошаговые сценарии и расшифровка статусов', keywords: 'справка руководство' },
]

export function sectionAt(path: string) {
  return sections.filter(s => s.to === path || path.startsWith(s.to + '/'))
    .sort((a, b) => b.to.length - a.to.length)[0]
}

export function availableSections(permissions: string[], term = '') {
  const query = term.trim().toLowerCase()
  return sections.filter(s => ((!s.permission || permissions.includes(s.permission)) && (s.to !== "/settings" || permissions.length > 0)) &&
    [s.label, s.group, s.title, s.description, s.keywords].join(' ').toLowerCase().includes(query))
}
