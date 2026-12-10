import ChatsPage from '@/views/ChatsPage'
import { ProtectedPage } from '@/components/ProtectedPage'

export default function Page() {
  return <ProtectedPage><ChatsPage /></ProtectedPage>
}
