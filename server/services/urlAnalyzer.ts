export interface UrlSafetyAnalysis {
  normalizedUrl: string;
  hostname: string;
  protocol: string;
  riskLevel: 'low' | 'medium' | 'high';
  verifiedFacts: string[];
  suspiciousIndicators: string[];
  recommendations: string[];
}

const SUSPICIOUS_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'top',
  'xyz',
  'zip',
  'mov',
  'click',
  'work',
  'support',
  'rest',
  'country',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
]);

const DANGEROUS_EXTENSIONS =
  /\.(exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|msi|msp|apk|iso|img|lnk|hta|dll|jar)(\?|#|$)/i;

const DOUBLE_EXTENSION_RE =
  /\.(pdf|docx?|xlsx?|pptx?|png|jpg|jpeg|txt)\.(exe|scr|bat|cmd|ps1|vbs|js|msi|lnk|apk)(\?|#|$)/i;

const PHISHING_PATH_KEYWORDS =
  /(login|verify|secure-?update|account-?suspend|webscr|banking|kyc|confirm-?otp|wallet-?connect|reset-?password)/i;

export function extractFirstUrl(text: string): string | null {
  const match = text.match(/https?:\/\/[^\s<>"')]+/i);
  if (match) return match[0];
  // Match bare domain with path if user omitted scheme, e.g. login-paypal.tk/verify
  const bare = text.match(/\b([a-z0-9-]+\.)+[a-z]{2,12}(\/[^\s<>"')]*)?/i);
  if (bare && !bare[0].includes('@')) {
    return `https://${bare[0]}`;
  }
  return null;
}

export function analyzeUrlStaticSafety(rawUrl: string): UrlSafetyAnalysis | null {
  let candidate = rawUrl.trim();
  if (!candidate) return null;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }

  const verifiedFacts: string[] = [];
  const suspiciousIndicators: string[] = [];
  const recommendations: string[] = [];

  const hostname = parsed.hostname.toLowerCase();
  const protocol = parsed.protocol.toLowerCase();
  const tld = hostname.split('.').pop() || '';
  const dotCount = (hostname.match(/\./g) || []).length;

  verifiedFacts.push(`Protocol: ${protocol.replace(':', '').toUpperCase()}`);
  verifiedFacts.push(`Host: ${hostname}${parsed.port ? ` (port ${parsed.port})` : ''}`);
  if (parsed.pathname && parsed.pathname !== '/') {
    verifiedFacts.push(`Path: ${parsed.pathname.slice(0, 80)}`);
  }

  if (protocol === 'http:') {
    suspiciousIndicators.push('Unencrypted HTTP transport (no TLS certificate protection; credentials can be intercepted).');
  }

  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.startsWith('[')) {
    suspiciousIndicators.push('Uses a raw IP address instead of a verifiable domain name (common in phishing/malware droppers).');
  }

  if (hostname.includes('xn--')) {
    suspiciousIndicators.push('Contains Punycode (xn--) internationalized domain label, which can mask homograph lookalike characters.');
  }

  if (/[^\x00-\x7F]/.test(hostname)) {
    suspiciousIndicators.push('Contains non-ASCII Unicode characters in the hostname (possible IDN homograph spoofing).');
  }

  if (parsed.username || parsed.password || candidate.includes('@')) {
    suspiciousIndicators.push('Contains "@" userinfo syntax before the real host, often used to disguise the true destination domain.');
  }

  if (dotCount >= 4) {
    suspiciousIndicators.push(`Deeply nested subdomain (${dotCount} dots), often used to mimic trusted brand names on an unrelated root domain.`);
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    suspiciousIndicators.push(`Uses high-abuse top-level domain (.${tld}).`);
  }

  if (URL_SHORTENERS.has(hostname)) {
    suspiciousIndicators.push(`Uses URL shortener (${hostname}), obscuring the true destination URL.`);
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    suspiciousIndicators.push(`Targets non-standard web port :${parsed.port}.`);
  }

  if (DOUBLE_EXTENSION_RE.test(parsed.pathname)) {
    suspiciousIndicators.push('Path uses a disguised double extension (e.g. .pdf.exe) characteristic of executable malware.');
  } else if (DANGEROUS_EXTENSIONS.test(parsed.pathname)) {
    suspiciousIndicators.push('Path points directly to an executable, script, or installer file type.');
  }

  if (PHISHING_PATH_KEYWORDS.test(`${hostname}${parsed.pathname}${parsed.search}`)) {
    suspiciousIndicators.push('Contains credential/verification lure keywords (e.g., verify, login, otp, suspend) — verify the root domain carefully.');
  }

  let riskLevel: UrlSafetyAnalysis['riskLevel'] = 'low';
  if (
    suspiciousIndicators.length >= 3 ||
    DOUBLE_EXTENSION_RE.test(parsed.pathname) ||
    DANGEROUS_EXTENSIONS.test(parsed.pathname) ||
    parsed.username !== '' ||
    hostname.includes('xn--') ||
    /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)
  ) {
    riskLevel = 'high';
  } else if (suspiciousIndicators.length >= 1) {
    riskLevel = 'medium';
  }

  if (riskLevel === 'high') {
    recommendations.push('Do NOT enter credentials, OTPs, or download/run files from this link.');
    recommendations.push('Navigate directly to the organization’s official website via a trusted bookmark instead of clicking this URL.');
  } else if (riskLevel === 'medium') {
    recommendations.push('Inspect the root domain (rightmost two labels) carefully before signing in.');
    recommendations.push('Check for HTTPS padlock and avoid entering sensitive credentials unless verified.');
  } else {
    recommendations.push('No high-risk static URL syntax flags were found, though static checks cannot inspect live page content or unknown zero-day compromises.');
  }

  return {
    normalizedUrl: parsed.toString(),
    hostname,
    protocol,
    riskLevel,
    verifiedFacts,
    suspiciousIndicators,
    recommendations,
  };
}
