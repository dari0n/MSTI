import { ProtectedPage } from '@/components/ProtectedPage'
import ServerStatus from '@/views/ServerStatus'

export default function Page() {
  return <ProtectedPage><ServerStatus /></ProtectedPage>
}
