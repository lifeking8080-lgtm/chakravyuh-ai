export type AppView = 'landing' | 'user-auth' | 'admin-auth' | 'user-dashboard' | 'admin-dashboard' | 'password-recovery';
export type UserStatus = 'pending' | 'approved' | 'rejected' | 'revoked' | 'suspended';
export type UserRole = 'user' | 'admin';
export type ThemePreference = 'light' | 'dark' | 'system';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface UserProfile {
  id: string;
  username: string;
  email: string;
  display_name?: string | null;
  role: UserRole;
  status: UserStatus;
  webauthn_enabled: boolean;
  app_lock_enabled: boolean;
  app_lock_pin_hash: string | null;
  app_lock_salt: string | null;
  app_lock_timeout_sec: number;
  vault_kdf_salt: string | null;
  vault_kdf_iterations: number;
  vault_verifier_ciphertext: string | null;
  vault_verifier_iv: string | null;
  recovery_code_hash?: string | null;
  recovery_code_salt?: string | null;
  deleted_at?: string | null;
  deleted_by?: string | null;
  added_by_admin_id?: string | null;
  role_granted_by?: string | null;
  role_granted_at?: string | null;
  created_at: string;
  approved_at: string | null;
  revoked_at: string | null;
}

export interface UserSettingsRecord {
  user_id: string;
  theme: ThemePreference;
  admin_theme?: ThemePreference;
  security_notifications: boolean;
  voice_assistant_enabled: boolean;
  assistant_language?: string;
  auto_speak_replies?: boolean;
  alert_on_new_device?: boolean;
  alert_on_failed_login?: boolean;
  emergency_recovery_email?: string | null;
  updated_at?: string;
}

export interface AccessRequestRecord {
  id: string;
  request_code: string;
  user_id: string;
  username: string;
  email: string;
  status: 'pending' | 'approved' | 'rejected';
  user_agent: string | null;
  ip_address: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_at: string;
}

export type VaultItemType = 'text' | 'image' | 'document';

export type VaultItemCategory =
  | 'bank_account'
  | 'digital_id'
  | 'secret_credential'
  | 'confidential_note'
  | 'uploaded_file';

export interface VaultFolderRecord {
  id: string;
  user_id: string;
  name: string;
  color?: string | null;
  created_at: string;
  updated_at?: string;
}

export interface VaultItemRecord {
  id: string;
  user_id: string;
  label: string;
  item_type: VaultItemType;
  folder_id?: string | null;
  category?: VaultItemCategory | null;
  aad_version?: number | null;
  ciphertext: string;
  iv: string;
  salt: string;
  algorithm: string;
  kdf_iterations: number;
  integrity_hash: string;
  file_name: string | null;
  mime_type: string | null;
  size_bytes: number | null;
  created_at: string;
}

export interface WebAuthnCredentialRecord {
  id: string;
  user_id: string;
  credential_id: string;
  public_key_spki: string;
  device_label: string;
  transports: string[];
  sign_count: number;
  last_used_at: string | null;
  created_at: string;
}

export interface LoginHistoryRecord {
  id: string;
  user_id: string | null;
  email: string;
  username: string | null;
  success: boolean;
  auth_method: string;
  ip_address: string | null;
  user_agent: string | null;
  failure_reason: string | null;
  created_at: string;
}

export interface UserSessionRecord {
  id: string;
  user_id: string;
  session_fingerprint: string;
  device_info: string | null;
  device_name?: string | null;
  ip_address: string | null;
  is_active: boolean;
  is_trusted?: boolean;
  last_active_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface FirewallEventRecord {
  id: string;
  user_id: string | null;
  source_ip: string;
  method: string;
  endpoint: string;
  rule_triggered: string;
  action: 'allowed' | 'throttled' | 'blocked';
  severity: RiskLevel;
  payload_excerpt: string | null;
  user_agent: string | null;
  created_at: string;
}

export interface FirewallRulesConfig {
  sqli: boolean;
  xss: boolean;
  path_traversal: boolean;
  command_injection: boolean;
  null_byte: boolean;
  rate_limiting: boolean;
  scanner_block: boolean;
}

export interface SystemSecurityConfig {
  firewall_enabled: boolean;
  ids_enabled: boolean;
  firewall_rules: FirewallRulesConfig;
  rate_limit_general: number;
  rate_limit_sensitive: number;
}

export type TrafficDirection = 'incoming' | 'outgoing';
export type TrafficAction = 'allowed' | 'throttled' | 'blocked' | 'error';

export interface TrafficLogEntry {
  id: string;
  direction: TrafficDirection;
  method: string;
  endpoint: string;
  status_code: number;
  latency_ms: number;
  source_ip: string | null;
  user_id: string | null;
  action: TrafficAction;
  service_target: string;
  created_at: string;
}

export interface TrafficSummarySnapshot {
  collectedSince: string;
  lastEventCollectedAt: string | null;
  totalIncoming: number;
  totalOutgoing: number;
  failedRequests: number;
  blockedOrThrottledRequests: number;
  avgLatencyMs: number;
  recentLogs: TrafficLogEntry[];
}

export interface BlockedIpRecord {
  id: string;
  ip_address: string;
  reason: string;
  blocked_by: string;
  expires_at: string | null;
  is_active: boolean;
  created_at: string;
}

export interface IdsAlertRecord {
  id: string;
  user_id: string | null;
  alert_type: string;
  category?: string | null;
  request_ref?: string | null;
  recommended_response?: string | null;
  severity: RiskLevel;
  source_ip: string | null;
  description: string;
  action_taken: string;
  resolved: boolean;
  resolved_by: string | null;
  resolved_at: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface SecurityEventRecord {
  id: string;
  user_id: string | null;
  layer: 'firewall' | 'ids' | 'encryption' | 'ai_intelligence' | 'auth' | 'vault';
  event_type: string;
  status: 'success' | 'warning' | 'error';
  severity: RiskLevel;
  actor: string;
  details: string;
  ip_address: string | null;
  created_at: string;
}

export interface RiskFactor {
  code: string;
  label: string;
  points: number;
  detail: string;
}

export type AiProviderName = 'groq' | 'gemini' | 'openai';

export interface AiProviderHealthStatus {
  provider: AiProviderName;
  configured: boolean;
  model: string;
  priorityOrder: number;
  healthy: boolean;
  lastCheckedAt: string | null;
  lastSuccessAt: string | null;
  lastErrorAt: string | null;
  lastErrorMessage: string | null;
  lastLatencyMs: number | null;
  totalRequests: number;
  totalFailures: number;
}

export interface SystemErrorRecord {
  id: string;
  source: 'backend' | 'database' | 'auth' | 'ai_provider' | 'storage' | 'frontend';
  severity: 'warning' | 'error' | 'critical';
  endpoint: string | null;
  error_code: string | null;
  message: string;
  context: Record<string, unknown>;
  created_at: string;
}

export type AiActionType =
  | 'update_user_status'
  | 'update_user_role'
  | 'block_ip'
  | 'unblock_ip'
  | 'update_firewall_config'
  | 'toggle_lockdown'
  | 'resolve_ids_alert';

export interface AiActionProposalRecord {
  id: string;
  admin_id: string | null;
  action_type: AiActionType;
  target_id: string | null;
  target_label: string;
  proposed_payload: Record<string, unknown>;
  purpose: string;
  impact_summary: string;
  status: 'pending' | 'approved' | 'rejected' | 'executed' | 'failed' | 'expired';
  decision_by: string | null;
  decision_at: string | null;
  execution_result: string | null;
  expires_at: string;
  created_at: string;
}

export interface IntelligentReportSection {
  id: number;
  key: string;
  title: string;
  status: 'healthy' | 'attention' | 'critical' | 'unavailable';
  summary: string;
  details: string[];
}

export interface IntelligentReportFinding {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  title: string;
  affectedComponent: string;
  evidence: string;
  timestamp: string;
  confidence: 'high' | 'medium' | 'low';
  recommendation: string;
}

export interface IntelligentSystemReport {
  reportId: string;
  generatedAt: string;
  generatedBy: string;
  windowHours: number;
  aiAvailable: boolean;
  engineMode: AiProviderName | 'deterministic_baseline';
  modelUsed: string;
  aiError: string | null;
  overallStatus: 'healthy' | 'elevated' | 'high_risk' | 'critical';
  executiveSummary: string;
  spokenSummary: string;
  sections: IntelligentReportSection[];
  findings: IntelligentReportFinding[];
  proposedActions: AiActionProposalRecord[];
  unavailableSources: string[];
  providerHealthSnapshot: AiProviderHealthStatus[];
}

export interface AlbumPhotoRecord {
  id: string;
  user_id: string;
  storage_path: string;
  file_name: string;
  caption: string | null;
  mime_type: 'image/jpeg' | 'image/png' | 'image/webp';
  size_bytes: number;
  width: number | null;
  height: number | null;
  created_at: string;
  updated_at?: string;
  signed_url: string | null;
}

export interface RiskAssessment {
  riskScore: number;
  riskLevel: RiskLevel;
  engineType: 'deterministic_rule_engine' | 'hybrid_llm_assisted' | 'multi_provider_llm';
  aiAvailable?: boolean;
  provider?: AiProviderName | 'none';
  modelUsed?: string | null;
  aiError?: string | null;
  factors: RiskFactor[];
  recommendations: string[];
  summary: string;
  assessedAt: string;
}

export interface AdminAuditLogRecord {
  id: string;
  admin_id: string;
  admin_email: string;
  action: string;
  target_user_id: string | null;
  target_username: string | null;
  details: string;
  created_at: string;
}

export interface SystemSecurityState {
  emergency_lockdown: boolean;
  lockdown_reason: string | null;
  activated_by_email: string | null;
  activated_at: string | null;
}

export interface HealthStatus {
  ok: boolean;
  service: string;
  timestamp: string;
  supabaseConfigured: boolean;
  supabaseConnected?: boolean;
  supabaseDbLatencyMs?: number | null;
  authServiceStatus?: 'healthy' | 'degraded' | 'unconfigured';
  aiEngineMode: 'deterministic_rule_engine' | 'hybrid_llm_assisted' | 'multi_provider_llm';
  groqConfigured?: boolean;
  geminiConfigured?: boolean;
  openAiConfigured?: boolean;
  aiProviders?: AiProviderHealthStatus[];
  recentErrorCount?: number;
  storageBucket?: string;
  emergencyLockdown?: boolean;
  firewallEnabled?: boolean;
  idsEnabled?: boolean;
  firewallRules?: FirewallRulesConfig;
  rateLimitGeneral?: number;
  rateLimitSensitive?: number;
  monitoringPipelineStatus?: string;
  lastEventCollectedAt?: string | null;
  trafficTotals?: {
    totalIncoming: number;
    totalOutgoing: number;
    failedRequests: number;
    blockedOrThrottledRequests: number;
    avgLatencyMs: number;
  };
  uptimeSeconds?: number;
  latencyMs?: number;
}

export type ThreatClassification = 'confirmed_threat' | 'potential_threat';
export type ThreeTierThreatStatus = 'normal_activity' | 'suspicious_activity' | 'confirmed_incident';

export interface IpThreatSummary {
  ipAddress: string;
  totalEvents: number;
  blockedFirewallCount: number;
  failedLoginCount: number;
  openIdsAlerts: number;
  highestSeverity: RiskLevel;
  lastSeen: string;
  isCurrentlyBlocked: boolean;
}

export interface RealIdsAnalysisSnapshot {
  analyzedAt: string;
  windowHours: number;
  idsEnabled?: boolean;
  threatLevel: 'nominal' | 'elevated' | 'high' | 'critical';
  confirmedThreatsCount: number;
  potentialThreatsCount: number;
  openAlertsCount: number;
  resolvedAlertsCount: number;
  blockedRequestsCount: number;
  throttledRequestsCount: number;
  failedLoginsCount: number;
  activeBlockedIpsCount: number;
  classifiedIncidents: Array<{
    id: string;
    alertType: string;
    category?: string;
    classification: ThreatClassification;
    threeTierStatus?: ThreeTierThreatStatus;
    severity: RiskLevel;
    sourceIp: string | null;
    description: string;
    actionTaken: string;
    requestRef?: string | null;
    recommendedResponse?: string;
    isTestEvent?: boolean;
    createdAt: string;
  }>;
  topSuspiciousIps: IpThreatSummary[];
  monitoringCapabilities: {
    monitoredLayers: string[];
    environmentLimitations: string[];
  };
}

export interface AdminIdsAnalysisResult {
  snapshot: RealIdsAnalysisSnapshot;
  summary: string;
  recommendations: string[];
  aiAvailable?: boolean;
  engineMode: AiProviderName | 'deterministic_baseline' | 'groq_llm' | 'openai_llm' | 'deterministic_rule_engine';
  modelUsed: string;
  aiError?: string | null;
}

export interface UrlSafetyAnalysis {
  normalizedUrl: string;
  hostname: string;
  protocol: string;
  riskLevel: 'low' | 'medium' | 'high';
  verifiedFacts: string[];
  suspiciousIndicators: string[];
  recommendations: string[];
}
