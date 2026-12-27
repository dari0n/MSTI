import { ProtectedPage } from '@/components/ProtectedPage'
import { StixInbox } from '@/components/StixInbox'

export default function Page() {
  return <ProtectedPage><StixInbox early /></ProtectedPage>
}
