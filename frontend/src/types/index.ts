export interface User {
  id: string
  email: string
  roles: string[]
  permissions: string[]
  mfa_enabled: boolean
}

export interface Session {
  user: User
  csrf_token: string
}

export interface LoginResult {
  mfa_required: boolean
  mfa_setup_required: boolean
  csrf_token: string
  user: User | null
}

export interface MFAEnrollment {
  secret: string
  otpauth_url: string
}

export interface MFAConfirmation {
  recovery_codes: string[]
  user: User
  csrf_token: string
}

export interface ChatSettings {
  language: string
  severity: string[]
  categories: string[]
  asset_relevance: string[]
  exploit_intelligence: Record<string, boolean>
  weekly_digest: Record<string, unknown>
  publication_mode: 'AUTOMATIC' | 'APPROVAL_REQUIRED'
  publication_frequency_seconds: number
}

export interface Chat {
  id: string
  telegram_chat_id: number
  title: string
  description: string | null
  enabled: boolean
  blocked_until: string | null
  removed_at: string | null
  resource_version: number
  settings: ChatSettings
  created_at: string
  updated_at: string
}

export interface Page<T> {
  items: T[]
  next_cursor: string | null
  total: number | null
}

export interface Operation {
  operation_id: string
  status: string
  progress: number
  result_ref: string | null
  error: string | null
  status_url: string
}

export interface Publication {
  id: string
  chat_id: string
  delivery_key: string
  kind: string
  status: string
  publication_reason: string
  telegram_message_id: number | null
  attempt_count: number
  next_attempt_at: string | null
  sent_at: string | null
  last_error: string | null
  created_at: string
  updated_at: string
}

export interface AuditEntry {
  id: string
  actor_user_id: string | null
  actor_type: string
  action: string
  target_type: string
  target_id: string
  reason: string | null
  request_id: string | null
  before_json: Record<string, unknown> | null
  after_json: Record<string, unknown> | null
  created_at: string
}

export interface DashboardSummary {
  total_chats: number
  enabled_chats: number
  publications_sent: number
  publications_failed: number
  publications_pending: number
  phase: string
  intelligence_status: string
}

export interface Settings {
  values: {
    'telegram.publishing_enabled': boolean
    'system.timezone': string
    'news.language': string
  }
  secret_metadata: { telegram_bot_token: { is_configured: boolean } }
  resource_version: number
}
