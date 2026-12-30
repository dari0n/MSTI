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

export interface ManagedUser extends User {
  is_active: boolean
  resource_version: number
  created_at: string
  updated_at: string
}

export interface UserListResponse {
  items: ManagedUser[]
  total: number
  limit: number
  offset: number
}

export interface RegistrationAvailability {
  enabled: boolean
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

export interface VendorProduct {
  vendor: string
  product: string
}

export interface ChatSettings {
  daily_at?: string
  signal_alerts?: boolean
  edit_updates?: boolean
  post_template?: string
  language: string
  severity: string[]
  categories: string[]
  vendor_products: VendorProduct[]
  asset_relevance: string[]
  exploit_intelligence: Record<string, boolean>
  weekly_digest: Record<string, unknown>
  publication_mode: 'AUTOMATIC' | 'APPROVAL_REQUIRED' | 'LIVE_CVE' | 'PRIORITY_CVE'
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
  subject: string | null
  status: string
  publication_reason: string
  telegram_message_id: number | null
  attempt_count: number
  hourly_preview?: string | null
  scheduled?: boolean
  edited?: boolean
  next_attempt_at: string | null
  sent_at: string | null
  last_error: string | null
  created_at: string
  updated_at: string
}

export interface ModerationHistoryEntry {
  id: string
  action: 'SUBMITTED' | 'APPROVE' | 'REJECT'
  actor_user_id: string | null
  reason: string | null
  created_at: string
}

export interface ModerationItem {
  id: string
  chat_id: string
  chat_title: string
  telegram_chat_id: number
  vulnerability_id: string
  vulnerability_revision: number
  kind: 'VULNERABILITY_ALERT'
  subject: string
  title: string
  severity: string | null
  reason_code: 'APPROVAL_REQUIRED' | 'MISSING_CVSS' | 'INVALID_CVSS'
  matched_products: VendorProduct[]
  text: string
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'ARCHIVED'
  resource_version: number
  decided_by_user_id: string | null
  decision_reason: string | null
  decided_at: string | null
  publication_id: string | null
  created_at: string
  updated_at: string
}

export interface ModerationDetail extends ModerationItem {
  history: ModerationHistoryEntry[]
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
  moderation_pending: number
  phase: string
  intelligence_status: string
}

export interface Settings {
  values: {
    'telegram.publishing_enabled': boolean
    'telegram.quiet_hours': {enabled:boolean;start:string;end:string}
    'telegram.auto_first': boolean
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
  tor_configured: boolean
  id: string
  name: string
  type: 'CISA_KEV' | 'NVD_CVE' | 'OSV' | 'CVE_ORG' | 'GITHUB_ADVISORIES' | 'RSS_ATOM' | 'RED_HAT_CVE'
  base_url: string
  enabled: boolean
  poll_interval_seconds: number
  config: {
    use_tor?: boolean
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

export interface OffsetPage<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

export interface SourceFetch {
  id: string
  source_id: string
  status: 'RUNNING' | 'SUCCEEDED' | 'FAILED'
  http_status: number | null
  items_received: number
  items_created: number
  items_updated: number
  duration_ms: number
  error: string | null
  started_at: string
  finished_at: string | null
}

export interface SourceItem {
  id: string
  source_id: string
  external_id: string
  canonical_url: string | null
  content_hash: string
  language: string
  source_published_at: string | null
  source_modified_at: string | null
  fetched_at: string
  content_preview: string
  created_at: string
  updated_at: string
}

export interface SourceItemDetail extends SourceItem {
  content_text: string
  raw_payload: Record<string, unknown>
}

export interface VulnerabilityTag {
  key: string
  label: string
  manual: boolean
  product: boolean
}

export interface Vulnerability {
  possible_duplicates?: string[]
  tags?: VulnerabilityTag[]
  id: string
  record_type: 'CVE' | 'ADVISORY'
  cve_id: string | null
  advisory_id: string | null
  title: string
  canonical_summary: string
  cvss_score: number | null
  cvss_version: string | null
  cvss_source?: string | null
  cvss_vector: string | null
  cve_status: string | null
  cwe_ids: string[]
  categories: string[]
  published_at: string | null
  last_modified_at: string | null
  first_seen_at: string
  last_seen_at: string
  sources: string[]
  source_links?: import('@/lib/references').Citation[]
}

export interface VersionRange {
  id: string
  version_scheme: string
  status: 'AFFECTED' | 'UNAFFECTED'
  introduced: string | null
  fixed: string | null
  last_affected: string | null
  start_including: string | null
  start_excluding: string | null
  end_including: string | null
  end_excluding: string | null
  excluded_versions: string[]
  exact_versions: string[]
  all_versions: boolean
}

export interface VulnerabilityDetail extends Vulnerability {
  version: number
  assessments?: Array<{source:string;author:string|null;role:string|null;score:number;version:string|null;vector:string|null}>
  affected_products: Array<{
    vendor: string
    product: string
    cpe23: string
    patch_status: string
    conditions: Record<string, unknown>
    version_ranges: VersionRange[]
  }>
  snapshots_count: number
}
