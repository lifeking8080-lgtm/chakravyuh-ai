import { getSupabaseAdmin } from '../lib/supabaseAdmin.js';

export interface RiskFactor {
  code: string;
  label: string;
  points: number;
  detail: string;
}

export interface RiskAssessmentResult {
  riskScore: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  engineType: 'deterministic_rule_engine' | 'hybrid_llm_assisted';
  factors: RiskFactor[];
  recommendations: string[];
  summary: string;
}

export async function computeUserRiskAssessment(userId: string): Promise<RiskAssessmentResult> {
  const admin = getSupabaseAdmin();
  if (!admin) {
    throw new Error('Supabase admin client unavailable.');
  }

  const twentyFourHoursAgo = new Date(Date.now() - 24 * 60 * 60_000).toISOString();

  const [
    { data: profile },
    { count: failedLogins24h },
    { data: unresolvedAlerts },
    { count: firewallBlocks24h },
    { count: activeSessions },
    { count: passkeyCount },
  ] = await Promise.all([
    admin.from('profiles').select('username, webauthn_enabled, app_lock_enabled, vault_verifier_ciphertext').eq('id', userId).single(),
    admin.from('login_history').select('*', { count: 'exact', head: true }).eq('user_id', userId).eq('success', false).gte('created_at', twentyFourHoursAgo),
    admin.from('ids_alerts').select('id, alert_type, severity').eq('user_id', userId).eq('resolved', false),
    admin.from('firewall_events').select('*', { count: 'exact', head: true }).eq('user_id', userId).neq('action', 'allowed').gte('created_at', twentyFourHoursAgo),
    admin.from('user_sessions').select('*', { count: 'exact', head: true }).eq('user_id', userId).eq('is_active', true),
    admin.from('webauthn_credentials').select('*', { count: 'exact', head: true }).eq('user_id', userId),
  ]);

  let score = 0;
  const factors: RiskFactor[] = [];
  const recommendations: string[] = [];

  const failures = failedLogins24h || 0;
  if (failures > 0) {
    const pts = Math.min(30, failures * 8);
    score += pts;
    factors.push({
      code: 'RECENT_FAILED_LOGINS',
      label: `${failures} failed login attempt(s) in 24h`,
      points: pts,
      detail: 'Repeated authentication failures elevate credential-stuffing or brute-force exposure.',
    });
    recommendations.push('Review your recent Login & Session History and verify all attempts originated from your own devices.');
  }

  const alerts = unresolvedAlerts || [];
  if (alerts.length > 0) {
    const hasCritical = alerts.some((a) => a.severity === 'critical' || a.severity === 'high');
    const pts = Math.min(35, alerts.length * (hasCritical ? 15 : 8));
    score += pts;
    factors.push({
      code: 'UNRESOLVED_IDS_ALERTS',
      label: `${alerts.length} unresolved IDS alert(s)`,
      points: pts,
      detail: 'Intrusion Detection System flagged suspicious sign-in or access anomalies.',
    });
    recommendations.push('Inspect your open IDS alerts in Security Layers and revoke unrecognized sessions.');
  }

  const fwBlocks = firewallBlocks24h || 0;
  if (fwBlocks > 0) {
    const pts = Math.min(20, fwBlocks * 6);
    score += pts;
    factors.push({
      code: 'FIREWALL_INTERCEPTIONS',
      label: `${fwBlocks} blocked/throttled request(s) in 24h`,
      points: pts,
      detail: 'Firewall rules intercepted malformed or rate-limited traffic associated with your session.',
    });
  }

  if (!profile?.app_lock_enabled) {
    score += 10;
    factors.push({
      code: 'APP_LOCK_DISABLED',
      label: 'App Lock PIN is disabled',
      points: 10,
      detail: 'Without an App Lock PIN, an unlocked browser tab exposes dashboard views if left unattended.',
    });
    recommendations.push('Enable App Lock with a 4–8 digit PIN in Account Settings.');
  }

  if (!profile?.webauthn_enabled || (passkeyCount || 0) === 0) {
    score += 10;
    factors.push({
      code: 'PASSKEY_NOT_ENROLLED',
      label: 'WebAuthn / Passkey not enrolled',
      points: 10,
      detail: 'Enrolling a hardware-backed passkey provides phishing-resistant second-factor verification.',
    });
    recommendations.push('Register a device passkey (Touch ID / Face ID / Windows Hello) in Account Settings if supported by your browser.');
  }

  if ((activeSessions || 0) > 3) {
    score += 8;
    factors.push({
      code: 'MULTIPLE_ACTIVE_SESSIONS',
      label: `${activeSessions} concurrent active sessions`,
      points: 8,
      detail: 'Multiple concurrent sessions increase exposure on shared or older devices.',
    });
    recommendations.push('Revoke stale sessions from Account Settings -> Active Sessions.');
  }

  if (!profile?.vault_verifier_ciphertext) {
    recommendations.push('Initialize your AES-256-GCM Zero-Knowledge Vault passphrase before storing sensitive documents.');
  }

  if (recommendations.length === 0) {
    recommendations.push('All primary security controls (App Lock, Passkey, clean IDS history) are active. Continue periodic session reviews.');
  }

  score = Math.min(100, Math.max(0, score));
  const riskLevel: RiskAssessmentResult['riskLevel'] =
    score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'medium' : 'low';

  let engineType: RiskAssessmentResult['engineType'] = 'deterministic_rule_engine';
  let summary =
    factors.length === 0
      ? `Account posture is healthy (Risk Score ${score}/100 — LOW). No unresolved IDS alerts or failed login spikes detected.`
      : `Explainable Rule Engine calculated a ${riskLevel.toUpperCase()} risk score (${score}/100) based on ${factors.length} active telemetry factor(s).`;

  const openAiKey = process.env.OPENAI_API_KEY;
  const groqKey = process.env.GROQ_API_KEY;
  if (openAiKey || groqKey) {
    try {
      const apiUrl = openAiKey
        ? 'https://api.openai.com/v1/chat/completions'
        : 'https://api.groq.com/openai/v1/chat/completions';
      const apiKey = openAiKey || groqKey!;
      const model = openAiKey
        ? process.env.OPENAI_MODEL || 'gpt-4o-mini'
        : process.env.GROQ_MODEL || 'llama-3.3-70b-versatile';

      const llmRes = await fetch(apiUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          temperature: 0.2,
          max_tokens: 180,
          messages: [
            {
              role: 'system',
              content:
                'You are Chakravyuh AI Security Analyst. Summarize the user security posture in 2 concise, factual sentences based strictly on the provided telemetry.',
            },
            {
              role: 'user',
              content: JSON.stringify({ score, riskLevel, factors, recommendations }),
            },
          ],
        }),
      });

      if (llmRes.ok) {
        const json = (await llmRes.json()) as {
          choices?: Array<{ message?: { content?: string } }>;
        };
        const aiText = json.choices?.[0]?.message?.content?.trim();
        if (aiText) {
          summary = aiText;
          engineType = 'hybrid_llm_assisted';
        }
      }
    } catch {
      // Gracefully fall back to deterministic summary
    }
  }

  await admin.from('ai_risk_assessments').insert({
    user_id: userId,
    risk_score: score,
    risk_level: riskLevel,
    engine_type: engineType,
    factors,
    recommendations,
    summary,
  });

  return {
    riskScore: score,
    riskLevel,
    engineType,
    factors,
    recommendations,
    summary,
  };
}
