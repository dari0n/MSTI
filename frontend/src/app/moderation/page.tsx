import ModerationPage from '@/views/ModerationPage'
import { ProtectedPage } from '@/components/ProtectedPage'

export default function Page() {
  return <ProtectedPage><ModerationPage /></ProtectedPage>
}
