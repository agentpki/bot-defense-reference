// AgentPKI bot-defense middleware — drop-in for any edge runtime.
//
// One function. One HTTP call to the verifier. Returns a structured result
// you can fold into your existing decision pipeline.
//
// Designed to NEVER make your decisions worse: if the verifier is
// unreachable, the result is { verdict: 'unknown' } and you fall through to
// your existing detection unchanged.

const PASSPORT_HEADER = 'AgentPKI-Token';
const DEFAULT_VERIFIER = 'https://verify.agentpki.dev/v1/verify';
const DEFAULT_TIMEOUT_MS = 100;

export interface SitePolicy {
  min_tier?: 1 | 2 | 3;
  required_scopes?: string[];
  max_abuse_score?: number;
  require_signed?: boolean;
  allow_t1?: boolean;
}

export interface AgentPKICheckOptions {
  /** Override the verifier endpoint. Default: https://verify.agentpki.dev/v1/verify */
  verifierUrl?: string;
  /** Site policy gates evaluated by the verifier. */
  sitePolicy?: SitePolicy;
  /** Custom fetch (use this to wire a Workers KV cache layer in front). */
  fetch?: typeof fetch;
  /** Hard timeout (ms). Default 100. */
  timeoutMs?: number;
}

export interface AgentPKIResult {
  /** Was an AgentPKI-Token header present at all? */
  present: boolean;
  /** Verifier verdict. Undefined if not present, 'unknown' on verifier error. */
  verdict?: 'allow' | 'throttle' | 'deny' | 'unknown';
  /** Decoded passport claims (only present on verdict='allow'). */
  passport?: {
    issuer: string;
    issuer_name?: string;
    agent_id: string;
    scopes: string[];
    tier: 1 | 2 | 3;
    expires_at: number;
    jti: string;
  };
  /** Network-wide abuse score for this agent. 0.0–1.0. */
  abuse_score?: number;
  /** Issuer-suggested rate hint (advisory). */
  rate_limit?: { rpm?: number; daily?: number };
  /** Failure reason if verdict !== 'allow'. */
  failure_reason?: string;
  /** Worker-side verifier latency (ms). */
  elapsed_ms?: number;
}

/**
 * Check the incoming request for an AgentPKI passport.
 *
 * Returns a structured result your decision pipeline can fold into its
 * existing signals. This function is SIGNAL-ONLY — it doesn't decide
 * allow/throttle/deny by itself; that's your policy's job.
 *
 * @example
 *   const agentpki = await checkAgentPKI(req, {
 *     sitePolicy: { min_tier: 2, max_abuse_score: 0.5 }
 *   });
 *   if (agentpki.verdict === 'allow') {
 *     // verified legitimate agent — bypass your overblock
 *   }
 */
export async function checkAgentPKI(
  request: Request,
  opts: AgentPKICheckOptions = {},
): Promise<AgentPKIResult> {
  const token = request.headers.get(PASSPORT_HEADER);
  if (!token) {
    return { present: false };
  }

  // Detect mode B (signed) by presence of Signature-Input header
  const sigInput = request.headers.get('Signature-Input');
  const sig = request.headers.get('Signature');
  const mode: 'A' | 'B' = sigInput && sig ? 'B' : 'A';

  // For mode B, compute body sha256 if there's a body
  let body_sha256: string | undefined;
  if (mode === 'B' && request.body) {
    try {
      const buf = await request.clone().arrayBuffer();
      if (buf.byteLength > 0) {
        const digest = await crypto.subtle.digest('SHA-256', buf);
        body_sha256 = bufferToBase64(digest);
      }
    } catch {
      // body unreadable; fall through and let the verifier reject
    }
  }

  const verifyBody = {
    token,
    mode,
    request: {
      method: request.method,
      url: request.url,
      body_sha256: body_sha256 ?? null,
      signature_input: sigInput ?? undefined,
      signature: sig ?? undefined,
    },
    site_policy: opts.sitePolicy,
  };

  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const verifierUrl = opts.verifierUrl ?? DEFAULT_VERIFIER;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);

  try {
    const res = await fetchImpl(verifierUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(verifyBody),
      signal: ctl.signal,
    });

    if (!res.ok) {
      return {
        present: true,
        verdict: 'unknown',
        failure_reason: `verifier_http_${res.status}`,
      };
    }

    const verdict = (await res.json()) as {
      verdict: 'allow' | 'throttle' | 'deny' | 'unknown';
      passport?: AgentPKIResult['passport'];
      abuse_score?: number;
      rate_limit?: { rpm?: number; daily?: number };
      failure_reason?: string;
      elapsed_ms?: number;
    };

    // Build conditionally to satisfy exactOptionalPropertyTypes — never
    // assign `undefined` to an optional property; just omit it.
    const out: AgentPKIResult = { present: true, verdict: verdict.verdict };
    if (verdict.passport) out.passport = verdict.passport;
    if (verdict.abuse_score !== undefined) out.abuse_score = verdict.abuse_score;
    if (verdict.rate_limit) out.rate_limit = verdict.rate_limit;
    if (verdict.failure_reason) out.failure_reason = verdict.failure_reason;
    if (verdict.elapsed_ms !== undefined) out.elapsed_ms = verdict.elapsed_ms;
    return out;
  } catch (e) {
    // Timeout, network error, JSON parse failure, etc.
    // CRITICAL: fall through to verdict='unknown'. Never throw — your
    // existing detection still runs.
    return {
      present: true,
      verdict: 'unknown',
      failure_reason: e instanceof Error ? e.message : String(e),
    };
  } finally {
    clearTimeout(timer);
  }
}

function bufferToBase64(buf: ArrayBuffer): string {
  let bin = '';
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}
