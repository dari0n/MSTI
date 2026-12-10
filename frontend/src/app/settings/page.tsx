import SettingsPage from '@/views/SettingsPage'
import { ProtectedPage } from '@/components/ProtectedPage'

export default function Page() {
  return <ProtectedPage><SettingsPage /></ProtectedPage>
}
