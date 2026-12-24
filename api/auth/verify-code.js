import {
  checkVerifyAttemptAllowed,
  clearVerifyFailures,
  extractClientIp,
  getAdultEmbedUrl,
  getAuthSecret,
  issueAdultSessionToken,
  jsonResponse,
  maskEmail,
  normalizeEmail,
  recordVerifyFailure,
  verifyOtpChallenge,
} from "../_lib/auth.js";

export async function handleVerifyCode(request, deps = {}) {
  const env = deps.env || process.env;
  const nowMs = deps.nowMs || Date.now();

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "请求格式错误，请重新提交验证码。" }, 400);
  }

  if (body?.confirmedAdult !== true) {
    return jsonResponse(
      { ok: false, error: "请先勾选「确认本人已满 18 周岁」；未满 18 周岁请直接使用青少版。" },
      400
    );
  }

  const email = normalizeEmail(body?.email);
  if (!email) {
    return jsonResponse({ ok: false, error: "邮箱格式无效，请重新填写。" }, 400);
  }

  const secret = getAuthSecret(env);
  if (!secret) {
    console.error("[auth/verify-code] AUTH_SECRET is missing or shorter than 16 chars in production.");
    return jsonResponse(
      { ok: false, error: "服务端验证密钥尚未配置，暂时无法解锁成年版。" },
      503
    );
  }

  const ip = extractClientIp(request);
  const attemptKey = `${ip}:${email}`;
  const attemptCheck = checkVerifyAttemptAllowed({ key: attemptKey, nowMs });
  if (!attemptCheck.allowed) {
    return jsonResponse(
      {
        ok: false,
        error: `验证码连续输错次数过多，请在 ${attemptCheck.retryAfterSec} 秒后重试。`,
        retryAfterSec: attemptCheck.retryAfterSec,
      },
      429,
      { "Retry-After": String(attemptCheck.retryAfterSec) }
    );
  }

  const result = verifyOtpChallenge({
    email,
    code: String(body?.code || "").trim(),
    challenge: body?.challenge,
    exp: body?.exp,
    secret,
    nowMs,
  });

  if (!result.ok) {
    recordVerifyFailure({ key: attemptKey, nowMs });
    console.warn(`[auth/verify-code] rejected reason=${result.reason} email=${maskEmail(email)}`);
    const msgMap = {
      expired: "验证码已过期（超过 10 分钟），请重新获取。",
      invalid_code_format: "请输入完整的 6 位数字验证码。",
      invalid_challenge: "验证凭据无效，请重新获取验证码。",
      invalid_expiry: "验证凭据已失效，请重新获取验证码。",
      mismatch: "验证码不匹配：请确认所填邮箱与收到这封邮件的邮箱完全一致，且输入最新收到的 6 位数字。",
    };
    return jsonResponse({ ok: false, error: msgMap[result.reason] || "验证失败，请重试。" }, 401);
  }

  clearVerifyFailures({ key: attemptKey });
  const session = issueAdultSessionToken({ email: result.email, secret, nowMs });

  return jsonResponse(
    {
      ok: true,
      token: session.token,
      maskedEmail: session.maskedEmail,
      expiresAt: session.expiresAt,
      adultEmbedUrl: getAdultEmbedUrl(env),
    },
    200
  );
}

export async function POST(request) {
  return handleVerifyCode(request);
}
