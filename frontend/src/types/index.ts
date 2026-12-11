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

export interface SourceHealth {
  status: 'NEVER_RUN' | 'RUNNING' | 'HEALTHY' | 'ERROR'
  consecutive_failures: number
  last_started_at: string | null
  last_success_at: string | null
  last_error: string | null
  next_run_at: string | null
  item_count: number
}

export interface IntelligenceSource {
  id: string
  name: string
  type: 'CISA_KEV' | 'NVD_CVE' | 'OSV' | 'CVE_ORG' | 'GITHUB_ADVISORIES' | 'RSS_ATOM' | 'RED_HAT_CVE'
  base_url: string
  enabled: boolean
  poll_interval_seconds: number
  config: {
    results_per_page?: number
    cve_ids?: string[]
    max_pages?: number
    lookback_days?: number
    advisory_type?: string
    cve_id?: string
    feed_url?: string
    allowed_hosts?: string[]
    max_entries?: number
  }
  resource_version: number
  health: SourceHealth
  created_at: string
  updated_at: string
}

export interface SyncResult {
  source_id: string
  status: string
  items_received: number
  items_created: number
  items_updated: number
  error: string | null
}

export interface Vulnerability {
  id: string
  record_type: 'CVE' | 'ADVISORY'
  cve_id: string | null
  advisory_id: string | null
  title: string
  canonical_summary: string
  cvss_score: number | null
  cvss_version: string | null
  cvss_vector: string | null
  cve_status: string | null
  cwe_ids: string[]
  published_at: string | null
  last_modified_at: string | null
  first_seen_at: string
  last_seen_at: string
  sources: string[]
}

export interface VulnerabilityDetail extends Vulnerability {
  affected_products: Array<{
    vendor: string
    product: string
    cpe23: string | null
    patch_status: string
    conditions: Record<string, unknown>
  }>
  snapshots_count: number
}
