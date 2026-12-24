import crypto from "node:crypto";
import nodemailer from "nodemailer";

export const OTP_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const EMAIL_COOLDOWN_MS = 60 * 1000; // 60 seconds per email
export const IP_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
export const IP_MAX_SENDS = 10; // max 10 OTP sends per 15 min per IP
export const VERIFY_FAIL_WINDOW_MS = 10 * 60 * 1000;
export const VERIFY_MAX_FAILS = 8;

const DEFAULT_ADULT_EMBED_URL = "https://udify.app/chatbot/401h5b4EfPzuY3Tm";

// Ephemeral fallback secret for local non-production dev/tests only.
let ephemeralDevSecret = null;

// Per-instance anti-spam & brute-force trackers (best-effort within warm Fluid instances).
const emailCooldowns = new Map();
const ipSendBuckets = new Map();
const verifyFailBuckets = new Map();

export function resetRateLimitsForTesting() {
  emailCooldowns.clear();
  ipSendBuckets.clear();
  verifyFailBuckets.clear();
}

export function isProductionEnv(env = process.env) {
  return env.VERCEL === "1" || env.NODE_ENV === "production";
}

export function getAuthSecret(env = process.env) {
  const configured = (env.AUTH_SECRET || "").trim();
  if (configured.length >= 16) {
    return configured;
  }
  if (isProductionEnv(env)) {
    return null;
  }
  if (!ephemeralDevSecret) {
    ephemeralDevSecret = crypto.randomBytes(32).toString("hex");
  }
  return ephemeralDevSecret;
}

export function getAdultEmbedUrl(env = process.env) {
  return (env.ADULT_DIFY_EMBED_URL || DEFAULT_ADULT_EMBED_URL).trim();
}

export function normalizeEmail(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > 254 || /[\r\n]/.test(trimmed)) return "";
  // Practical strict email check (no spaces, single @, valid domain with TLD)
  const emailRe = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
  return emailRe.test(trimmed) ? trimmed : "";
}

export function maskEmail(email) {
  const normalized = normalizeEmail(email);
  if (!normalized) return "***";
  const [local, domain] = normalized.split("@");
  if (local.length <= 2) return `${local[0]}***@${domain}`;
  const prefix = local.slice(0, Math.min(3, local.length - 1));
  return `${prefix}***@${domain}`;
}

export function generateOtpCode() {
  // Cryptographically secure 6-digit numeric code (000000 - 999999)
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
}

function hmacSign(secret, payload) {
  return crypto.createHmac("sha256", secret).update(payload).digest("base64url");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function createOtpChallenge({ email, code, secret, nowMs = Date.now() }) {
  const normalized = normalizeEmail(email);
  if (!normalized) throw new Error("Invalid email");
  if (!/^\d{6}$/.test(code)) throw new Error("Invalid OTP code");
  if (!secret) throw new Error("Missing auth secret");

  const exp = nowMs + OTP_TTL_MS;
  const nonce = crypto.randomBytes(12).toString("base64url");
  const payload = `otp:v1:${normalized}:${code}:${exp}:${nonce}`;
  const sig = hmacSign(secret, payload);
  return {
    challenge: `${nonce}.${sig}`,
    exp,
  };
}

export function verifyOtpChallenge({ email, code, challenge, exp, secret, nowMs = Date.now() }) {
  const normalized = normalizeEmail(email);
  if (!normalized) return { ok: false, reason: "invalid_email" };
  const cleanCode = typeof code === "string" ? code.replace(/\s+/g, "") : "";
  if (!/^\d{6}$/.test(cleanCode)) {
    return { ok: false, reason: "invalid_code_format" };
  }
  if (typeof challenge !== "string" || !challenge.includes(".")) {
    return { ok: false, reason: "invalid_challenge" };
  }
  const expNum = Number(exp);
  if (!Number.isFinite(expNum) || expNum <= 0) {
    return { ok: false, reason: "invalid_expiry" };
  }
  if (nowMs > expNum) {
    return { ok: false, reason: "expired" };
  }
  // Reject implausibly far future expiry (defense against crafted exp)
  if (expNum - nowMs > OTP_TTL_MS + 60_000) {
    return { ok: false, reason: "invalid_expiry" };
  }

  const parts = challenge.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { ok: false, reason: "invalid_challenge" };
  }
  const [nonce, sig] = parts;
  const payload = `otp:v1:${normalized}:${cleanCode}:${expNum}:${nonce}`;
  const expectedSig = hmacSign(secret, payload);
  if (!safeEqual(sig, expectedSig)) {
    return { ok: false, reason: "mismatch" };
  }
  return { ok: true, email: normalized };
}

export function issueAdultSessionToken({ email, secret, nowMs = Date.now() }) {
  const normalized = normalizeEmail(email);
  if (!normalized) throw new Error("Invalid email");
  if (!secret) throw new Error("Missing auth secret");

  const exp = nowMs + SESSION_TTL_MS;
  const claims = {
    v: 1,
    sub: normalized,
    mask: maskEmail(normalized),
    adult: true,
    iat: nowMs,
    exp,
  };
  const encoded = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const sig = hmacSign(secret, `sess:v1:${encoded}`);
  return {
    token: `${encoded}.${sig}`,
    maskedEmail: claims.mask,
    expiresAt: exp,
  };
}

export function verifyAdultSessionToken({ token, secret, nowMs = Date.now() }) {
  if (typeof token !== "string" || !token.includes(".") || !secret) {
    return { ok: false, reason: "missing_token" };
  }
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { ok: false, reason: "malformed_token" };
  }
  const [encoded, sig] = parts;
  const expectedSig = hmacSign(secret, `sess:v1:${encoded}`);
  if (!safeEqual(sig, expectedSig)) {
    return { ok: false, reason: "invalid_signature" };
  }
  try {
    const claims = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    if (!claims || claims.v !== 1 || claims.adult !== true || typeof claims.sub !== "string") {
      return { ok: false, reason: "invalid_claims" };
    }
    if (typeof claims.exp !== "number" || nowMs >= claims.exp) {
      return { ok: false, reason: "expired" };
    }
    return {
      ok: true,
      email: claims.sub,
      maskedEmail: claims.mask || maskEmail(claims.sub),
      expiresAt: claims.exp,
    };
  } catch {
    return { ok: false, reason: "corrupt_payload" };
  }
}

export function extractClientIp(request) {
  const fwd = request.headers.get("x-forwarded-for") || "";
  if (fwd) {
    const first = fwd.split(",")[0]?.trim();
    if (first) return first;
  }
  return request.headers.get("x-real-ip") || "unknown";
}

function pruneTimestamps(list, cutoffMs) {
  return list.filter((ts) => ts > cutoffMs);
}

export function checkAndConsumeSendRate({ email, ip, nowMs = Date.now() }) {
  // 1. Per-email 60s cooldown
  const lastSent = emailCooldowns.get(email) || 0;
  const emailRemainMs = EMAIL_COOLDOWN_MS - (nowMs - lastSent);
  if (emailRemainMs > 0) {
    return {
      allowed: false,
      retryAfterSec: Math.ceil(emailRemainMs / 1000),
      reason: "email_cooldown",
    };
  }

  // 2. Per-IP sliding window (anti-DDoS / anti-mail-bomb)
  const ipKey = ip || "unknown";
  const recent = pruneTimestamps(ipSendBuckets.get(ipKey) || [], nowMs - IP_WINDOW_MS);
  if (recent.length >= IP_MAX_SENDS) {
    const oldest = recent[0];
    const retryAfterSec = Math.max(1, Math.ceil((oldest + IP_WINDOW_MS - nowMs) / 1000));
    ipSendBuckets.set(ipKey, recent);
    return {
      allowed: false,
      retryAfterSec,
      reason: "ip_rate_limit",
    };
  }

  emailCooldowns.set(email, nowMs);
  recent.push(nowMs);
  ipSendBuckets.set(ipKey, recent);
  return { allowed: true, retryAfterSec: 0 };
}

export function checkVerifyAttemptAllowed({ key, nowMs = Date.now() }) {
  const recent = pruneTimestamps(verifyFailBuckets.get(key) || [], nowMs - VERIFY_FAIL_WINDOW_MS);
  verifyFailBuckets.set(key, recent);
  if (recent.length >= VERIFY_MAX_FAILS) {
    const retryAfterSec = Math.max(1, Math.ceil((recent[0] + VERIFY_FAIL_WINDOW_MS - nowMs) / 1000));
    return { allowed: false, retryAfterSec };
  }
  return { allowed: true, retryAfterSec: 0 };
}

export function recordVerifyFailure({ key, nowMs = Date.now() }) {
  const recent = pruneTimestamps(verifyFailBuckets.get(key) || [], nowMs - VERIFY_FAIL_WINDOW_MS);
  recent.push(nowMs);
  verifyFailBuckets.set(key, recent);
}

export function clearVerifyFailures({ key }) {
  verifyFailBuckets.delete(key);
}

export function buildOtpEmailContent({ code, ttlMinutes = 10 }) {
  const subject = `【安心答】成年版登录验证码：${code}`;
  const text = [
    "你好，欢迎使用「乐天知性 · 安心答」。",
    "",
    `你的 18+ 成年版邮箱验证码为：${code}`,
    `有效期 ${ttlMinutes} 分钟，请勿转发给他人。`,
    "",
    "重要提示：",
    "- 安心答成年版仅面向年满 18 周岁的成年人提供科学性健康与亲密关系科普；",
    "- 未验证邮箱前，系统默认仅开放青少版（身体权与健康边界启蒙）；",
    "- 如非本人操作，请直接忽略本邮件。",
  ].join("\n");

  const html = `
<!doctype html>
<html lang="zh-CN">
<body style="margin:0;padding:24px;background:#f8f4ee;font-family:-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;color:#251e1b;">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border:1px solid #e6dbd1;border-radius:16px;overflow:hidden;">
    <div style="padding:20px 24px;background:#f3eae2;border-bottom:1px solid #e6dbd1;">
      <div style="font-size:18px;font-weight:700;color:#823724;letter-spacing:0.5px;">乐天知性 · 安心答</div>
      <div style="font-size:12px;color:#6c5e58;margin-top:4px;">18+ 成年版邮箱登录验证</div>
    </div>
    <div style="padding:24px;">
      <p style="margin:0 0 14px;font-size:14px;line-height:1.7;">你好！你正在申请解锁「安心答 · 成年版」（18+ 科学性健康与亲密关系科普）。请在页面输入以下 6 位验证码：</p>
      <div style="margin:18px 0;padding:16px;text-align:center;background:#f8f4ee;border:1px dashed #a64b35;border-radius:12px;">
        <span style="font-size:32px;font-weight:800;letter-spacing:8px;color:#823724;font-variant-numeric:tabular-nums;">${code}</span>
      </div>
      <p style="margin:0 0 12px;font-size:13px;color:#6c5e58;line-height:1.6;">验证码 <strong>${ttlMinutes} 分钟</strong>内有效，请勿泄露给他人。如非本人操作，请忽略此邮件。</p>
      <hr style="border:none;border-top:1px solid #efe6de;margin:18px 0;" />
      <p style="margin:0;font-size:12px;color:#857770;line-height:1.6;">安全提醒：安心答为公益性健康教育辅助工具，不替代医疗、心理或法律服务；未满 18 周岁请使用无需登录的青少版。</p>
    </div>
  </div>
</body>
</html>`.trim();

  return { subject, text, html };
}

export function createSmtpTransporter(env = process.env) {
  const user = (env.SMTP_USER || "").trim();
  const pass = (env.SMTP_PASS || "").trim();
  if (!user || !pass) return null;

  const host = (env.SMTP_HOST || "smtp.qq.com").trim();
  const port = Number(env.SMTP_PORT || 465);
  const secure = env.SMTP_SECURE ? env.SMTP_SECURE === "true" : port === 465;

  return nodemailer.createTransport({
    host,
    port,
    secure,
    auth: { user, pass },
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
  });
}

export async function sendOtpEmail({ to, code, env = process.env, transporter = null }) {
  const { subject, text, html } = buildOtpEmailContent({ code, ttlMinutes: Math.round(OTP_TTL_MS / 60_000) });

  const activeTransporter = transporter || createSmtpTransporter(env);
  if (!activeTransporter) {
    // Allow explicit local dev preview ONLY outside production/Vercel
    if (!isProductionEnv(env) && env.DEV_OTP_PREVIEW === "true") {
      return { delivered: true, mode: "dev_preview", previewCode: code };
    }
    return { delivered: false, reason: "smtp_not_configured" };
  }

  const fromAddress = (env.SMTP_FROM || "").trim() || `安心答 · 乐天知性 <${(env.SMTP_USER || "noreply@localhost").trim()}>`;
  await activeTransporter.sendMail({
    from: fromAddress,
    to,
    subject,
    text,
    html,
  });
  return { delivered: true, mode: "smtp" };
}

export function jsonResponse(body, status = 200, extraHeaders = {}) {
  return Response.json(body, {
    status,
    headers: {
      "Cache-Control": "no-store, max-age=0",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}
