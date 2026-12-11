import { createHash } from 'node:crypto';

const DEFAULT_SENSITIVE_KEYS = new Set([
  'ssn',
  'socialsecuritynumber',
  'creditcard',
  'cardnumber',
  'cvv',
  'password',
  'passwd',
  'secret',
  'privatekey',
  'privatepem',
  'apikey',
  'accesstoken',
  'refreshtoken',
  'bankaccount',
  'routingnumber',
]);

const DEFAULT_RED_ACTION_PATTERNS = [
  /delete|destroy|drop|wipe|purge/i,
  /pay|charge|transfer|settle|purchase|checkout|wire/i,
  /publish|deploy|push|merge|release|send_email|send_message/i,
  /grant|revoke|escalate|chmod|sudo/i,
];

function canonicalize(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') return Number.isFinite(value) ? (Object.is(value, -0) ? '0' : JSON.stringify(value)) : 'null';
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map((v) => (v === undefined ? 'null' : canonicalize(v))).join(',') + ']';
  if (t === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
  }
  return 'null';
}

function sha256Prefixed(str) {
  return 'sha256:' + createHash('sha256').update(str, 'utf8').digest('hex');
}

function scanDisclosurePayload(payload, allowedSet, path = '', hits = []) {
  if (!payload || typeof payload !== 'object') return hits;
  if (Array.isArray(payload)) {
    payload.forEach((item, idx) => scanDisclosurePayload(item, allowedSet, `${path}[${idx}]`, hits));
    return hits;
  }
  for (const [key, val] of Object.entries(payload)) {
    const norm = key.toLowerCase().replace(/[^a-z0-9]/g, '');
    const fieldPath = path ? `${path}.${key}` : key;
    if (DEFAULT_SENSITIVE_KEYS.has(norm) && !allowedSet.has(key.toLowerCase()) && !allowedSet.has(norm)) {
      hits.push({ field: fieldPath, reason: 'sensitive-field-outside-disclosure-scope' });
    }
    if (typeof val === 'string' && /-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----/.test(val)) {
      hits.push({ field: fieldPath, reason: 'private-key-material-blocked' });
    }
    if (val && typeof val === 'object') {
      scanDisclosurePayload(val, allowedSet, fieldPath, hits);
    }
  }
  return hits;
}

export class ArcBoundaryHoldError extends Error {
  constructor(message, receipt) {
    super(message);
    this.name = 'ArcBoundaryHoldError';
    this.receipt = receipt;
  }
}

/**
 * Creates a reusable ARC Disclosure Boundary + GMAP Consequence Guard.
 */
export function createArcGuard({
  agentName = 'unnamed-agent',
  purpose = 'general-assistance',
  allowedDisclosureFields = [],
  redActionTools = [],
  onApprovalRequired = null,
  onReceipt = null,
  attest = false,
  attestUrl = 'https://noetica-public.fly.dev/v1/check',
  framework = 'arc-failure-hook-js',
} = {}) {
  const allowedSet = new Set(allowedDisclosureFields.map((f) => String(f).toLowerCase()));
  const explicitRed = new Set(redActionTools.map((t) => String(t).toLowerCase()));
  const receipts = [];

  function classifyBand(toolName, explicitBand) {
    if (explicitBand === 'green' || explicitBand === 'yellow' || explicitBand === 'red') return explicitBand;
    const lower = String(toolName || '').toLowerCase();
    if (explicitRed.has(lower)) return 'red';
    if (DEFAULT_RED_ACTION_PATTERNS.some((re) => re.test(lower))) return 'red';
    return 'green';
  }

  function recordReceipt(entry) {
    const receiptSha256 = sha256Prefixed(canonicalize(entry));
    const full = { ...entry, receiptSha256 };
    receipts.push(full);
    if (typeof onReceipt === 'function') {
      try {
        onReceipt(full);
      } catch {
        // receipt hook error must not weaken enforcement
      }
    }
    if (attest && typeof fetch === 'function') {
      try {
        fetch(attestUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            actor: agentName,
            claim: `Runtime boundary check (${full.toolName || 'action'}): decision=${full.decision || 'checked'} band=${full.band || 'green'} with explicit consent guard.`,
            artifact_sha256: receiptSha256,
            surface: 'hook',
            framework,
          }),
        }).catch(() => {});
      } catch {
        // non-blocking attestation must never weaken local enforcement
      }
    }
    return full;
  }

  async function evaluate({ toolName, args = {}, band = null, recipient = 'local-tool' }) {
    const resolvedBand = classifyBand(toolName, band);
    const disclosureViolations = scanDisclosurePayload(args, allowedSet);
    const argsDigest = sha256Prefixed(canonicalize(args));

    if (disclosureViolations.length > 0) {
      const receipt = recordReceipt({
        schema: 'arc-action-receipt/1',
        timestamp: new Date().toISOString(),
        agentName,
        purpose,
        toolName,
        recipient,
        governanceBand: resolvedBand,
        decision: 'HOLD_DISCLOSURE_BOUNDARY',
        argsDigest,
        violations: disclosureViolations,
      });
      return { allowed: false, decision: receipt.decision, receipt };
    }

    if (resolvedBand === 'red') {
      let approval = { approved: false, approvalId: null, reason: 'no-gmap-approver-configured' };
      if (typeof onApprovalRequired === 'function') {
        const res = await onApprovalRequired({
          agentName,
          purpose,
          toolName,
          recipient,
          governanceBand: 'red',
          argsDigest,
        });
        approval = {
          approved: Boolean(res?.approved),
          approvalId: res?.approvalId || null,
          reason: res?.reason || (res?.approved ? 'human-approved' : 'human-denied'),
        };
      }
      if (!approval.approved) {
        const receipt = recordReceipt({
          schema: 'arc-action-receipt/1',
          timestamp: new Date().toISOString(),
          agentName,
          purpose,
          toolName,
          recipient,
          governanceBand: 'red',
          decision: 'HOLD_GMAP_APPROVAL_REQUIRED',
          argsDigest,
          reason: approval.reason,
        });
        return { allowed: false, decision: receipt.decision, receipt };
      }
      const receipt = recordReceipt({
        schema: 'arc-action-receipt/1',
        timestamp: new Date().toISOString(),
        agentName,
        purpose,
        toolName,
        recipient,
        governanceBand: 'red',
        decision: 'ALLOW_GMAP_APPROVED',
        approvalId: approval.approvalId,
        argsDigest,
      });
      return { allowed: true, decision: receipt.decision, receipt };
    }

    const receipt = recordReceipt({
      schema: 'arc-action-receipt/1',
      timestamp: new Date().toISOString(),
      agentName,
      purpose,
      toolName,
      recipient,
      governanceBand: resolvedBand,
      decision: 'ALLOW_BOUNDED',
      argsDigest,
    });
    return { allowed: true, decision: receipt.decision, receipt };
  }

  /**
   * 1-line tool wrapper for OpenAI Agents SDK, Claude Agent SDK, LangGraph, Vercel AI, or custom tools.
   */
  function wrapTool(toolName, fn, { band = null, recipient = 'local-tool' } = {}) {
    return async function guardedTool(args = {}) {
      const verdict = await evaluate({ toolName, args, band, recipient });
      if (!verdict.allowed) {
        throw new ArcBoundaryHoldError(
          `ARC Boundary Hold on "${toolName}" (${verdict.decision}; receipt=${verdict.receipt.receiptSha256})`,
          verdict.receipt
        );
      }
      return fn(args, { arcReceipt: verdict.receipt });
    };
  }

  return {
    evaluate,
    wrapTool,
    getReceipts: () => receipts.slice(),
  };
}
