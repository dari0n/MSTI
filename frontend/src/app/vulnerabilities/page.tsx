import { ProtectedPage } from '@/components/ProtectedPage'
import VulnerabilitiesPage from '@/views/VulnerabilitiesPage'

export default function Page() {
  return <ProtectedPage><VulnerabilitiesPage /></ProtectedPage>
}
