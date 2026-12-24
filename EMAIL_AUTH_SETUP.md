# 安心答 · QQ 邮箱验证码登录部署指南（Vercel + 自定义域名）

> 本文档对应「成年版必须经邮箱验证码登录并确认 18+ 后解锁，否则一律按青少版运行」的安全门禁方案。
> 友情提示：聊天中常被口误说成 "SFTP"，实际在 QQ 邮箱里叫 **POP3/SMTP 服务**，生成的 16 位英文字符串叫 **授权码**（不要填 QQ 登录密码）。

---

## 第一步：在 QQ 邮箱开启 SMTP 并生成 16 位授权码（1 分钟）

1. 电脑浏览器登录网页版 QQ 邮箱（[mail.qq.com](https://mail.qq.com/)）。
2. 点击顶部 **设置** → 切到 **账户**（或新版界面的 **账号与安全 → 安全设置**）。
3. 向下滚动找到 **POP3/IMAP/SMTP/Exchange/CardDAV/CalDAV 服务**。
4. 开启 **POP3/SMTP 服务**（按提示用绑定的手机号发一条验证短信）。
5. 验证通过后，页面会弹出一段 **16 位小写字母授权码**（如 `abcd efgh ijkl mnop`），复制保存好（去掉空格）。

---

## 第二步：将 `anxin-da` 部署到 Vercel（2 分钟）

由于 GitHub Pages 是纯静态托管，无法在服务端安全保管 QQ 邮箱授权码并执行 SMTP 发信，因此推荐使用 **Vercel（免费 Hobby 套餐即可）** 部署本仓库：

1. 登录 [Vercel Dashboard](https://vercel.com/) → **Add New → Project** → 导入 `xiao44119-sketch/anxin-da` 仓库。
2. Framework Preset 保持 **Other**（项目自带 `vercel.json` 与 `/api/auth/*` 无服务器函数，自动识别）。
3. 在 **Environment Variables** 中添加以下环境变量：

| 变量名 | 示例值 | 说明 |
|---|---|---|
| `SMTP_HOST` | `smtp.qq.com` | QQ 邮箱 SMTP 服务器（默认即此值） |
| `SMTP_PORT` | `465` | SSL 加密端口（默认 `465`） |
| `SMTP_USER` | `你的QQ号@qq.com` | 发信 QQ 邮箱账号 |
| `SMTP_PASS` | `16位授权码` | 第一步生成的授权码（**不是 QQ 密码**） |
| `SMTP_FROM` | `安心答 · 乐天知性 <你的QQ号@qq.com>` | 发件人显示名（邮箱需与 `SMTP_USER` 一致） |
| `AUTH_SECRET` | （32 位以上随机字符串） | 用于 HMAC-SHA256 签发验证码凭据与 7 天登录态，本地可用 `openssl rand -hex 32` 生成 |
| `ADULT_DIFY_EMBED_URL` | `https://udify.app/chatbot/401h5b4EfPzuY3Tm` | 受保护的成年版 Dify 嵌入链接，**仅在验证通过后由后端下发** |

4. 点击 **Deploy** 等待部署完成。

---

## 第三步：绑定子域名（可选，如 `anxin.finnlink.xyz`）

1. 在 Vercel 项目进入 **Settings → Domains** → 添加 `anxin.finnlink.xyz`。
2. 到域名解析商后台新增一条 `CNAME` 记录：主机记录 `anxin` → 指向 Vercel 给出的 `cname.vercel-dns.com`（或对应子域目标）。
3. 等待 1–5 分钟自动签发 HTTPS 证书即可访问。

---

## 防刷与安全机制说明

- **默认安全降级（Fail-Safe）**：任何未完成邮箱验证码登录的访客默认停留在 **青少版**，前端源码与未登录 DOM 中**完全不存在成年版 Dify 链接与 iframe**。
- **无状态加密凭据**：采用服务端 HMAC-SHA256 签名 challenge（10 分钟有效）与 7 天会话令牌，`crypto.timingSafeEqual` 防时序攻击，适配 Vercel Serverless 冷启动与多实例伸缩。
- **多层防刷 / 防 DDoS 滥用**：
  - 同邮箱 **60 秒**冷却限制；
  - 同 IP **15 分钟最多发送 10 次**验证码；
  - 同一 IP + 邮箱连续输错验证码 **8 次**自动锁定 10 分钟（防 6 位数字暴力破解）。
- **纯静态访问兜底**：若用户打开的是 GitHub Pages 静态镜像（无 `/api/auth/*`），系统自动停留在青少版并给出明确提示，**绝不绕过门禁**。

---

## 本地开发联调

```bash
npm install
# 方式 A：使用真实 QQ 邮箱发信（先复制 .env.example 为 .env.local 并填好 SMTP_USER / SMTP_PASS）
npm run dev

# 方式 B：本地免 SMTP 预览联调（验证码打印在终端，仅限非生产环境）
DEV_OTP_PREVIEW=true npm run dev
```

运行认证接口自动化测试：

```bash
npm run test:auth
```
