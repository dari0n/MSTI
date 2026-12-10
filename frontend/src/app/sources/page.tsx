import { ProtectedPage } from '@/components/ProtectedPage'
import SourcesPage from '@/views/SourcesPage'

export default function Page() {
  return <ProtectedPage><SourcesPage /></ProtectedPage>
}
