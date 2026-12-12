import UsersPage from '@/views/UsersPage'
import { ProtectedPage } from '@/components/ProtectedPage'

export default function Page() {
  return <ProtectedPage><UsersPage /></ProtectedPage>
}
