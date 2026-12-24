import {
  getAdultEmbedUrl,
  getAuthSecret,
  jsonResponse,
  verifyAdultSessionToken,
} from "../_lib/auth.js";

export async function handleSessionCheck(request, deps = {}) {
  const env = deps.env || process.env;
  const nowMs = deps.nowMs || Date.now();

  const secret = getAuthSecret(env);
  if (!secret) {
    console.error("[auth/session] AUTH_SECRET is missing or shorter than 16 chars in production.");
    return jsonResponse({ authenticated: false, error: "auth_not_configured" }, 503);
  }

  const authHeader = request.headers.get("authorization") || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const token = match ? match[1].trim() : "";

  if (!token) {
    return jsonResponse({ authenticated: false, reason: "missing_token" }, 401);
  }

  const verified = verifyAdultSessionToken({ token, secret, nowMs });
  if (!verified.ok) {
    return jsonResponse({ authenticated: false, reason: verified.reason }, 401);
  }

  return jsonResponse(
    {
      authenticated: true,
      maskedEmail: verified.maskedEmail,
      expiresAt: verified.expiresAt,
      adultEmbedUrl: getAdultEmbedUrl(env),
    },
    200
  );
}

export async function GET(request) {
  return handleSessionCheck(request);
}
