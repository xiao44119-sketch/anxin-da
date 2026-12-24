import {
  EMAIL_COOLDOWN_MS,
  checkAndConsumeSendRate,
  createOtpChallenge,
  extractClientIp,
  generateOtpCode,
  getAuthSecret,
  jsonResponse,
  maskEmail,
  normalizeEmail,
  sendOtpEmail,
} from "../_lib/auth.js";

export async function handleSendCode(request, deps = {}) {
  const env = deps.env || process.env;
  const nowMs = deps.nowMs || Date.now();
  const transporter = deps.transporter || null;

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "请求格式错误，请使用 JSON 提交邮箱。" }, 400);
  }

  const email = normalizeEmail(body?.email);
  if (!email) {
    return jsonResponse({ ok: false, error: "请输入有效的电子邮箱地址（如 QQ 邮箱、163 或学校/工作邮箱）。" }, 400);
  }

  const secret = getAuthSecret(env);
  if (!secret) {
    console.error("[auth/send-code] AUTH_SECRET is missing or shorter than 16 chars in production.");
    return jsonResponse(
      { ok: false, error: "服务端验证密钥尚未配置，当前仅开放青少版安全路线。请联系管理员完成 Vercel 环境变量配置。" },
      503
    );
  }

  const ip = extractClientIp(request);
  const rate = checkAndConsumeSendRate({ email, ip, nowMs });
  if (!rate.allowed) {
    const msg =
      rate.reason === "email_cooldown"
        ? `发送过于频繁，请在 ${rate.retryAfterSec} 秒后重试。`
        : `当前网络请求过于频繁（防刷保护已触发），请在 ${rate.retryAfterSec} 秒后重试。`;
    return jsonResponse(
      { ok: false, error: msg, retryAfterSec: rate.retryAfterSec },
      429,
      { "Retry-After": String(rate.retryAfterSec) }
    );
  }

  const code = deps.code || generateOtpCode();
  const { challenge, exp } = createOtpChallenge({ email, code, secret, nowMs });

  try {
    const mailResult = await sendOtpEmail({ to: email, code, env, transporter });
    if (!mailResult.delivered) {
      console.error("[auth/send-code] SMTP credentials not configured (SMTP_USER / SMTP_PASS missing).");
      return jsonResponse(
        {
          ok: false,
          code: "SMTP_NOT_CONFIGURED",
          error: "邮件发信服务尚未配置（请管理员在 Vercel 环境变量填入 QQ 邮箱 SMTP_USER 与 16 位授权码 SMTP_PASS）。在此之前，系统默认保持在青少版安全路线。",
        },
        503
      );
    }

    const payload = {
      ok: true,
      maskedEmail: maskEmail(email),
      challenge,
      exp,
      cooldownSec: Math.round(EMAIL_COOLDOWN_MS / 1000),
      message: "验证码已发送到你的邮箱（10 分钟内有效），如未收到请检查垃圾箱。",
    };
    if (mailResult.mode === "dev_preview" && mailResult.previewCode) {
      payload.devPreviewCode = mailResult.previewCode;
    }
    return jsonResponse(payload, 200);
  } catch (err) {
    console.error("[auth/send-code] SMTP delivery failed:", err?.message || err);
    return jsonResponse(
      {
        ok: false,
        error: "验证码发送失败，请检查邮箱地址是否正确，或稍后重试。",
      },
      502
    );
  }
}

export async function POST(request) {
  return handleSendCode(request);
}
