// The shapes the server sends. They follow internal/model and the plugin descriptors; secrets arrive
// masked as "********" and are never sent back in the clear.

export type Config = Record<string, string>

export interface SMTP {
  enabled: boolean
  host: string
  port: number
  security: string
  username: string
  password: string
  from: string
  to: string[] | null
}

export interface Settings {
  acme_directory: string
  acme_email: string
  renew_before_days: number
  keep_on_device: number
  warn_days: number
  probe_minutes: number
  dns_resolvers: string[] | null
  dns_check: string
  dns_wait_seconds: number
  notify_success: boolean
  alert_routing?: { email: string[] | null; webhook: string[] | null } | null
  smtp: SMTP
  webhook_url: string
  update_check_disabled: boolean
  test_builds: boolean
  trusted_proxies?: string[] | null
  require_two_factor?: boolean
}

export interface PersistRecord {
  domain: string
  name: string
  value: string
  issuer: string
  account: string
  wildcard: boolean
  status: "found" | "mismatch" | "missing" | "error" | string
  seen?: string[]
  detail?: string
  until?: number
  offered?: string[]
}

export interface PersistState {
  checked_at: string
  error?: string
  records?: PersistRecord[]
}

export interface Provider {
  id: string
  name: string
  kind: string
  config: Config
  authority?: string
  ca?: string
  directory?: string
  eab_kid?: string
  eab_hmac?: string
  email?: string
  validation?: string
  persist_until?: string
}

export interface Certificate {
  id: string
  name: string
  domains: string[]
  dns_id: string
  key_type: string
  enabled: boolean
  auto_renew: boolean
  source?: string
  imported_at?: string
  propagation_seconds: number
  persist?: PersistState
  serial: string
  issuer: string
  issued_domains: string[] | null
  not_before: string
  not_after: string
  last_attempt: string
  last_error: string
  issuing: boolean
  stage: string
  issued_directory: string
  cancelled_at: string
}

export interface Probe {
  addr: string
  serial: string
  subject: string
  issuer: string
  not_after: string
  match: boolean
  error: string
  checked_at: string
  bad: number
  chain_len: number
  self_signed: boolean
}

export interface Target {
  id: string
  name: string
  kind: string
  cert_id: string
  enabled: boolean
  config: Config
  deployed_serial: string
  auto_deploy: boolean
  paused: boolean
  deployed_at: string
  last_attempt: string
  last_error: string
  message: string
  probes: Probe[] | null
  deploying: boolean
}

export interface Login {
  id: string
  name: string
  config: Config
}

export interface Call {
  time: string
  op: string
  method: string
  host: string
  path: string
  detail?: string
  status: number
  ms: number
  error?: string
  answer?: string
  failed?: boolean
  proto?: string
  exit?: number
}

export interface Event {
  time: string
  level: string
  subject: string
  message: string
}

export interface AuditEntry {
  time: string
  user: string
  ip?: string
  action: string
  subject?: string
  detail?: string
}

export interface PendingDNS {
  id: string
  provider: string
  fqdn: string
  value: string
  since: string
  note: string
}

export interface DB {
  pending_dns: PendingDNS[]
  settings: Settings
  dns_providers: Provider[]
  certificates: Certificate[]
  targets: Target[]
  logins: Login[]
  events: Event[]
  audit: AuditEntry[]
}

export interface PublicUser {
  name: string
  created: string
  last_login?: string
  last_login_from?: string
  two_factor?: boolean
}

export interface UICert {
  tls?: boolean
  error?: string
  self_signed?: boolean
  bootstrap?: boolean
  subject?: string
  issuer?: string
  names?: string[]
  not_after?: string
  fingerprint?: string
  missing_names?: string[]
}

export interface UpdateInfo {
  available?: boolean
  latest?: string
  url?: string
  repo?: string
  error?: string
  checked_at?: string
}

export interface StateResponse {
  now: string
  me: string
  users: PublicUser[]
  ui_cert: UICert
  db: DB
  version: string
  update?: UpdateInfo | null
  can_update?: boolean
}

// ---- plugin descriptors (GET /api/schema)

export interface Choice {
  value: string
  label: string
  help?: string
}

export interface FieldDesc {
  key: string
  label: string
  type: string // text | password | textarea | bool | number | select | checks | hidden
  help?: string
  default?: string
  required?: boolean
  secret?: boolean
  options?: (string | { value: string; label: string })[]
  choices?: Choice[]
  row?: string
  show_if?: string
  advanced?: boolean
  steps?: string[]
  steps_title?: string
  autocomplete?: string
}

export interface CallDoc {
  op: string
  method: string
  path: string
  purpose: string
  when?: string
  changes: boolean
}

export interface Descriptor {
  kind: string
  vendor?: string
  hidden?: boolean
  manual?: boolean
  discover?: boolean
  label: string
  help?: string
  fields: FieldDesc[]
  calls?: CallDoc[]
  auto_verify?: boolean
  auto_verify_when?: string
  auto_verify_port?: string
  shared_login?: string[]
}

export interface CAPreset {
  id: string
  label: string
  directory?: string
  help?: string
  prevalidated?: boolean
}

export interface AlertType {
  id: string
  label: string
  group: string
  problem?: boolean
}

export interface Schema {
  dns: Descriptor[]
  eab_cas: CAPreset[]
  alert_types: AlertType[]
  targets: Descriptor[]
  allow_commands?: boolean
  login_fields: FieldDesc[]
  hostname: string
}
