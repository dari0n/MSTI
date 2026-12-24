import { Suggestions } from "@/components/Suggestions"
import type { Metadata, Viewport } from 'next'
import '@fontsource/manrope/400.css'
import '@fontsource/manrope/500.css'
import '@fontsource/manrope/600.css'
import '@fontsource/manrope/700.css'
import '@/index.css'
import { AuthProvider } from '@/hooks/useAuth'
import { Toaster } from 'sonner'

export const metadata: Metadata = {
  title: 'MailSec Intelligence',
  description: 'Панель управления MailSec Intelligence',
}

export const viewport: Viewport = { width: 'device-width', initialScale: 1, themeColor: '#0d1014' }

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="ru"><body><Suggestions /><AuthProvider>{children}</AuthProvider><Toaster theme="dark" position="bottom-right" closeButton /></body></html>
}
