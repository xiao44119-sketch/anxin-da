import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  OTP_TTL_MS,
  SESSION_TTL_MS,
  maskEmail,
  resetRateLimitsForTesting,
} from "../api/_lib/auth.js";
import { handleSendCode } from "../api/auth/send-code.js";
import { handleVerifyCode } from "../api/auth/verify-code.js";
import { handleSessionCheck } from "../api/auth/session.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const TEST_ENV = {
  AUTH_SECRET: "test-secret-key-at-least-32-chars-long-0123456789",
  SMTP_USER: "sender@qq.com",
  SMTP_PASS: "abcdefghijklmnop",
  ADULT_DIFY_EMBED_URL: "https://udify.app/chatbot/401h5b4EfPzuY3Tm",
};

function makeJsonReq(url, body, headers = {}) {
  return new Request(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-forwarded-for": "203.0.113.10",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

test("maskEmail hides local part safely", () => {
  assert.equal(maskEmail("3073812933@qq.com"), "307***@qq.com");
  assert.equal(maskEmail("ab@example.com"), "a***@example.com");
});

test("send-code rejects invalid email with 400", async () => {
  resetRateLimitsForTesting();
  const res = await handleSendCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/send-code", { email: "not-an-email" }),
    { env: TEST_ENV }
  );
  assert.equal(res.status, 400);
  const data = await res.json();
  assert.equal(data.ok, false);
});

test("send-code fails safe (503) in production if AUTH_SECRET or SMTP missing", async () => {
  resetRateLimitsForTesting();
  const prodNoSecret = await handleSendCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/send-code", { email: "adult@qq.com" }),
    { env: { VERCEL: "1", SMTP_USER: "a@qq.com", SMTP_PASS: "1234567890abcdef" } }
  );
  assert.equal(prodNoSecret.status, 503);

  resetRateLimitsForTesting();
  const prodNoSmtp = await handleSendCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/send-code", { email: "adult@qq.com" }),
    { env: { VERCEL: "1", AUTH_SECRET: TEST_ENV.AUTH_SECRET, DEV_OTP_PREVIEW: "true" } }
  );
  assert.equal(prodNoSmtp.status, 503);
  const body = await prodNoSmtp.json();
  assert.equal(body.devPreviewCode, undefined, "Production must NEVER leak devPreviewCode");
});

test("full email OTP lifecycle: send -> cooldown -> verify guards -> unlock -> session check", async () => {
  resetRateLimitsForTesting();
  const now = 1_800_000_000_000;
  const sentMessages = [];
  const mockTransporter = {
    async sendMail(msg) {
      sentMessages.push(msg);
      return { messageId: "mock-id-1" };
    },
  };

  // 1. Send OTP code
  const sendRes = await handleSendCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/send-code", { email: "UserAdult@QQ.com" }),
    { env: TEST_ENV, nowMs: now, transporter: mockTransporter, code: "482913" }
  );
  assert.equal(sendRes.status, 200);
  const sendData = await sendRes.json();
  assert.equal(sendData.ok, true);
  assert.equal(sendData.maskedEmail, "use***@qq.com");
  assert.ok(sendData.challenge);
  assert.equal(sentMessages.length, 1);
  assert.equal(sentMessages[0].to, "useradult@qq.com");
  assert.match(sentMessages[0].text, /482913/);
  assert.match(sentMessages[0].html, /482913/);

  // 2. Immediate resend blocked by 60s email cooldown (anti-spam)
  const retryRes = await handleSendCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/send-code", { email: "useradult@qq.com" }),
    { env: TEST_ENV, nowMs: now + 5_000, transporter: mockTransporter }
  );
  assert.equal(retryRes.status, 429);
  assert.ok(Number(retryRes.headers.get("retry-after")) >= 50);

  // 3. Verify rejects unchecked confirmedAdult
  const noCheckRes = await handleVerifyCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/verify-code", {
      email: "useradult@qq.com",
      code: "482913",
      confirmedAdult: false,
      challenge: sendData.challenge,
      exp: sendData.exp,
    }),
    { env: TEST_ENV, nowMs: now + 10_000 }
  );
  assert.equal(noCheckRes.status, 400);

  // 4. Verify rejects wrong OTP code
  const wrongCodeRes = await handleVerifyCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/verify-code", {
      email: "useradult@qq.com",
      code: "000000",
      confirmedAdult: true,
      challenge: sendData.challenge,
      exp: sendData.exp,
    }),
    { env: TEST_ENV, nowMs: now + 10_000 }
  );
  assert.equal(wrongCodeRes.status, 401);

  // 5. Verify rejects tampered challenge
  const tamperedRes = await handleVerifyCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/verify-code", {
      email: "useradult@qq.com",
      code: "482913",
      confirmedAdult: true,
      challenge: sendData.challenge + "x",
      exp: sendData.exp,
    }),
    { env: TEST_ENV, nowMs: now + 10_000 }
  );
  assert.equal(tamperedRes.status, 401);

  // 6. Verify rejects expired challenge
  const expiredRes = await handleVerifyCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/verify-code", {
      email: "useradult@qq.com",
      code: "482913",
      confirmedAdult: true,
      challenge: sendData.challenge,
      exp: sendData.exp,
    }),
    { env: TEST_ENV, nowMs: now + OTP_TTL_MS + 1000 }
  );
  assert.equal(expiredRes.status, 401);

  // 7. Verify succeeds with exact code (even with copied spaces) + confirmedAdult
  const okRes = await handleVerifyCode(
    makeJsonReq("https://anxin.finnlink.xyz/api/auth/verify-code", {
      email: "useradult@qq.com",
      code: " 482 913 ",
      confirmedAdult: true,
      challenge: sendData.challenge,
      exp: sendData.exp,
    }),
    { env: TEST_ENV, nowMs: now + 30_000 }
  );
  assert.equal(okRes.status, 200);
  const okData = await okRes.json();
  assert.equal(okData.ok, true);
  assert.ok(okData.token);
  assert.equal(okData.maskedEmail, "use***@qq.com");
  assert.equal(okData.adultEmbedUrl, TEST_ENV.ADULT_DIFY_EMBED_URL);

  // 8. Session endpoint validates token and rejects invalid/expired tokens
  const sessOk = await handleSessionCheck(
    new Request("https://anxin.finnlink.xyz/api/auth/session", {
      headers: { Authorization: `Bearer ${okData.token}` },
    }),
    { env: TEST_ENV, nowMs: now + 60_000 }
  );
  assert.equal(sessOk.status, 200);
  const sessData = await sessOk.json();
  assert.equal(sessData.authenticated, true);
  assert.equal(sessData.adultEmbedUrl, TEST_ENV.ADULT_DIFY_EMBED_URL);

  const sessMissing = await handleSessionCheck(
    new Request("https://anxin.finnlink.xyz/api/auth/session"),
    { env: TEST_ENV, nowMs: now + 60_000 }
  );
  assert.equal(sessMissing.status, 401);

  const sessTampered = await handleSessionCheck(
    new Request("https://anxin.finnlink.xyz/api/auth/session", {
      headers: { Authorization: `Bearer ${okData.token}tamper` },
    }),
    { env: TEST_ENV, nowMs: now + 60_000 }
  );
  assert.equal(sessTampered.status, 401);

  const sessExpired = await handleSessionCheck(
    new Request("https://anxin.finnlink.xyz/api/auth/session", {
      headers: { Authorization: `Bearer ${okData.token}` },
    }),
    { env: TEST_ENV, nowMs: now + SESSION_TTL_MS + 60_000 }
  );
  assert.equal(sessExpired.status, 401);
});

test("static security & craft assertions on index.html and e3_cards.json", () => {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  assert.equal(
    html.includes("401h5b4EfPzuY3Tm"),
    false,
    "Adult Dify embed URL must NEVER be hardcoded in index.html"
  );
  assert.equal(
    /transition\s*:\s*all\b/i.test(html),
    false,
    "index.html must not use transition: all"
  );
  assert.equal(
    html.includes('data-mode="minor"'),
    true,
    "index.html must default to minor fail-safe mode"
  );

  const cards = JSON.parse(fs.readFileSync(path.join(ROOT, "e3_cards.json"), "utf8"));
  assert.equal(cards.length, 12, "e3_cards.json must have 12 balanced lessons (3x4 grid)");
});
