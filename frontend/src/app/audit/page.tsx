import AuditPage from '@/views/AuditPage'
import { ProtectedPage } from '@/components/ProtectedPage'

export default function Page() {
  return <ProtectedPage><AuditPage /></ProtectedPage>
}
