import PersonalSettings from '@/components/PersonalSettings'
import { ProtectedPage } from '@/components/ProtectedPage'

export default function Page() {
  return <ProtectedPage><PersonalSettings /></ProtectedPage>
}
