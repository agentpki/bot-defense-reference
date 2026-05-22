// Reference vendor decision pipeline — Cloudflare Worker demonstrating how
// AgentPKI plugs into an existing bot-defense decision flow.
//
// This Worker:
//   1. Runs your existing bot detection (placeholder here)
//   2. Calls the AgentPKI middleware to check for a verified passport
//   3. Combines both signals into a final action: allow / throttle / deny
//   4. Annotates the response with X-* headers so you can see WHY
//
// Fork this. Replace `simulateBotDetection` with your actual model. Tune
// `decideAccess` to your policy. Deploy to your own Cloudflare account.

import { checkAgentPKI, type AgentPKIResult } from './middleware.js';

export interface Env {
  ORIGIN_URL: string;
  VERIFIER_URL: string;
}

interface Decision {
  action: 'allow' | 'throttle' | 'deny';
  reason: string;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    // ─── 1. Your existing detection ──────────────────────────────────
    const botScore = simulateBotDetection(req);

    // ─── 2. AgentPKI check (~5 ms cached, ~50 ms cold) ───────────────
    const agentpki = await checkAgentPKI(req, {
      verifierUrl: env.VERIFIER_URL,
      sitePolicy: {
        // Site (your customer) sets these. Hard-coded here for demo.
        min_tier: 1,
        max_abuse_score: 0.5,
      },
      timeoutMs: 100,
    });

    // ─── 3. Combine signals → decide ─────────────────────────────────
    const decision = decideAccess(botScore, agentpki);

    // ─── 4. Annotate + respond ───────────────────────────────────────
    const headers: Record<string, string> = {
      'X-Bot-Score': botScore.toFixed(2),
      'X-AgentPKI-Verdict': agentpki.verdict ?? 'absent',
      'X-AgentPKI-Tier': agentpki.passport?.tier.toString() ?? '-',
      'X-AgentPKI-Issuer': agentpki.passport?.issuer ?? '-',
      'X-AgentPKI-Abuse': agentpki.abuse_score?.toString() ?? '-',
      'X-AgentPKI-Elapsed-Ms': agentpki.elapsed_ms?.toString() ?? '-',
      'X-Decision': decision.action,
      'X-Decision-Reason': decision.reason,
    };

    if (decision.action === 'deny') {
      return json({ decision }, 403, headers);
    }
    if (decision.action === 'throttle') {
      headers['Retry-After'] = '5';
      return json({ decision, retry_after_seconds: 5 }, 429, headers);
    }

    // Action: allow → in production, forward to the origin. Demo just echoes.
    return json(
      {
        decision,
        agentpki,
        bot_score: botScore,
        origin_would_be: env.ORIGIN_URL,
      },
      200,
      headers,
    );
  },
} satisfies ExportedHandler<Env>;

// ════════════════════════════════════════════════════════════════════════
// Decision matrix — combine bot-detection score + AgentPKI verdict.
// This is what each vendor tunes to their policy.
// ════════════════════════════════════════════════════════════════════════

function decideAccess(botScore: number, agentpki: AgentPKIResult): Decision {
  // BUCKET 1: AgentPKI passport present and verified — trust it (mostly)
  if (agentpki.verdict === 'allow' && agentpki.passport) {
    const tier = agentpki.passport.tier;
    const abuse = agentpki.abuse_score ?? 0;

    // High-tier, low-abuse → unconditional allow
    if (tier >= 2 && abuse < 0.1) {
      return { action: 'allow', reason: 'agentpki-trusted' };
    }

    // Valid passport but high abuse score — throttle even though signature checks out
    if (abuse > 0.5) {
      return { action: 'throttle', reason: 'agentpki-valid-high-abuse' };
    }

    // T1 with high bot-score is the ambiguous case — fall back to throttle
    if (tier === 1 && botScore > 0.85) {
      return { action: 'throttle', reason: 'agentpki-t1-suspicious-traffic' };
    }

    return { action: 'allow', reason: 'agentpki-verified' };
  }

  // BUCKET 2: Passport present but verification FAILED
  // Active attempt to spoof — block harder than no-passport case
  if (agentpki.present && agentpki.verdict !== 'allow' && agentpki.verdict !== 'unknown') {
    return { action: 'deny', reason: `agentpki-${agentpki.failure_reason ?? 'invalid'}` };
  }

  // BUCKET 3: No passport (or verifier unreachable) — fall back to existing detection
  if (botScore > 0.85) {
    return { action: 'deny', reason: 'bot-score-high-no-passport' };
  }
  if (botScore > 0.5) {
    return { action: 'throttle', reason: 'bot-score-medium-no-passport' };
  }
  return { action: 'allow', reason: 'bot-score-low' };
}

// ════════════════════════════════════════════════════════════════════════
// Placeholder for your real bot detection model.
// Replace this with whatever you already use: TLS fingerprinting, behavioral
// analysis, ML inference, IP reputation, device-pinning, etc.
// ════════════════════════════════════════════════════════════════════════

function simulateBotDetection(req: Request): number {
  const ua = req.headers.get('user-agent') ?? '';
  // Crude UA-based heuristic for demo purposes ONLY.
  if (/curl\/|python-requests|libwww-perl|wget\/|Go-http-client/i.test(ua)) return 0.95;
  if (/headlessChrome|PhantomJS|puppeteer|playwright/i.test(ua)) return 0.90;
  if (ua === '' || ua.length < 20) return 0.75;
  if (/Mozilla.*Chrome|Mozilla.*Safari|Mozilla.*Firefox/i.test(ua)) return 0.15;
  return 0.5;
}

function json(body: unknown, status: number, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      ...extraHeaders,
    },
  });
}
