import Dashboard from '@/views/Dashboard'
import { ProtectedPage } from '@/components/ProtectedPage'

export default function Page() {
  return <ProtectedPage><Dashboard /></ProtectedPage>
}
