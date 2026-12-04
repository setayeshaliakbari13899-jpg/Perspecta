
const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const encoder = new TextEncoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders }
  });
}

function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromB64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function hmac(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(message))
  );
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function validateTelegramInitData(initData, botToken, maxAgeSeconds) {
  if (!initData || !botToken) throw new Error("اطلاعات ورود تلگرام کامل نیست.");

  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash");
  const authDate = Number(params.get("auth_date"));

  if (!receivedHash || !Number.isFinite(authDate)) {
    throw new Error("اطلاعات ورود تلگرام معتبر نیست.");
  }

  const age = Math.floor(Date.now() / 1000) - authDate;
  if (age < -60 || age > maxAgeSeconds) {
    throw new Error("زمان اعتبار ورود تلگرام تمام شده است.");
  }

  const dataCheckString = [...params.entries()]
    .filter(([key]) => key !== "hash")
    .map(([key, value]) => `${key}=${value}`)
    .sort()
    .join("\n");

  const secretKey = await hmac(encoder.encode("WebAppData"), botToken);
  const calculatedHash = await hmac(secretKey, dataCheckString);

  let received;
  try {
    received = Uint8Array.from(
      receivedHash.match(/.{2}/g).map(x => parseInt(x, 16))
    );
  } catch {
    throw new Error("امضای ورود نامعتبر است.");
  }

  if (!safeEqual(calculatedHash, received)) {
    throw new Error("امضای ورود تلگرام تأیید نشد.");
  }

  const userText = params.get("user");
  if (!userText) throw new Error("اطلاعات کاربر تلگرام پیدا نشد.");

  const user = JSON.parse(userText);
  if (!user.id) throw new Error("شناسه کاربر تلگرام معتبر نیست.");

  return user;
}

async function signSession(payload, secret) {
  const body = b64url(encoder.encode(JSON.stringify(payload)));
  const signature = await hmac(encoder.encode(secret), body);
  return `${body}.${b64url(signature)}`;
}

async function verifySession(token, secret) {
  if (!token || !secret) return null;

  const [body, signature, extra] = token.split(".");
  if (!body || !signature || extra) return null;

  const expected = await hmac(encoder.encode(secret), body);

  let actual;
  try {
    actual = fromB64url(signature);
  } catch {
    return null;
  }

  if (!safeEqual(expected, actual)) return null;

  try {
    const payload = JSON.parse(
      new TextDecoder().decode(fromB64url(body))
    );

    if (!payload.sub || payload.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
}

async function getUser(request, env) {
  const header = request.headers.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  return verifySession(token, env.SESSION_SECRET);
}

function cleanFileName(name) {
  return (name || "homework")
    .replace(/[\\/\r\n\0]/g, "_")
    .slice(0, 120);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // ثبت Webhook در تلگرام
    if (
      url.pathname === "/api/setup-webhook" &&
      request.method === "GET"
    ) {
      if (
        !env.WEBHOOK_SETUP_KEY ||
        url.searchParams.get("key") !== env.WEBHOOK_SETUP_KEY
      ) {
        return new Response("Unauthorized", { status: 401 });
      }

      if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_WEBHOOK_SECRET) {
        return json({ ok: false, error: "Telegram secrets are missing." }, 500);
      }

      const result = await fetch(
        `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/setWebhook`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            url: "https://perspecta.setayesh-aliakbari-13899.workers.dev/api/telegram-webhook",
            secret_token: env.TELEGRAM_WEBHOOK_SECRET,
            allowed_updates: ["message"]
          })
        }
      );

      return new Response(await result.text(), {
        headers: { "content-type": "application/json; charset=utf-8" }
      });
    }

    // دریافت پیام‌های ربات تلگرام
    if (
      url.pathname === "/api/telegram-webhook" &&
      request.method === "POST"
    ) {
      const secret = request.headers.get(
        "x-telegram-bot-api-secret-token"
      );

      if (
        !env.TELEGRAM_WEBHOOK_SECRET ||
        secret !== env.TELEGRAM_WEBHOOK_SECRET
      ) {
        return new Response("Unauthorized", { status: 401 });
      }

      const update = await request.json();
      const message = update.message;

      if (message?.text?.trim()?.startsWith("/start")) {
        const telegramResponse = await fetch(
          `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              chat_id: message.chat.id,
              text: "سلام! به پرسپکتا خوش اومدی 🌱\nبرای ورود به سامانه روی دکمه زیر بزن.",
              reply_markup: {
                inline_keyboard: [[
                  {
                    text: "ورود به پرسپکتا",
                    web_app: {
                      url: "https://perspecta.setayesh-aliakbari-13899.workers.dev"
                    }
                  }
                ]]
              }
            })
          }
        );

        if (!telegramResponse.ok) {
          console.error("Telegram sendMessage failed:", await telegramResponse.text());
        }
      }

      return json({ ok: true });
    }

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": url.origin,
          "access-control-allow-headers": "authorization,content-type",
          "access-control-allow-methods": "GET,POST,OPTIONS"
        }
      });
    }

    try {
      if (url.pathname === "/api/health" && request.method === "GET") {
        return json({
          ok: true,
          app: "Perspecta",
          timestamp: new Date().toISOString()
        });
      }

      if (
        url.pathname === "/api/auth/telegram" &&
        request.method === "POST"
      ) {
        const body = await request.json();

        const telegramUser = await validateTelegramInitData(
          body.initData,
          env.TELEGRAM_BOT_TOKEN,
          Number(env.TELEGRAM_AUTH_MAX_AGE_SECONDS || 86400)
        );

        const telegramId = String(telegramUser.id);

        await env.DB.prepare(`
          INSERT INTO users (telegram_id, first_name, last_name, username)
          VALUES (?, ?, ?, ?)
          ON CONFLICT(telegram_id) DO UPDATE SET
          first_name=excluded.first_name,
          last_name=excluded.last_name,
          username=excluded.username,
          updated_at=datetime('now')
        `).bind(
          telegramId,
          telegramUser.first_name || "",
          telegramUser.last_name || "",
          telegramUser.username || null
        ).run();

        const token = await signSession(
          {
            sub: telegramId,
            exp: Math.floor(Date.now() / 1000) + 60 * 60 * 12
          },
          env.SESSION_SECRET
        );

        return json({
          ok: true,
          token,
          user: {
            id: telegramId,
            firstName: telegramUser.first_name || "",
            username: telegramUser.username || null
          }
        });
      }

      const session = await getUser(request, env);

      if (!session) {
        return json({
          ok: false,
          error: "برای ادامه، مینی‌اپ را از داخل ربات تلگرام باز کنید."
        }, 401);
      }

      if (url.pathname === "/api/me" && request.method === "GET") {
        const user = await env.DB.prepare(`
          SELECT telegram_id, first_name, last_name, username, role, image_count
          FROM users WHERE telegram_id = ?
        `).bind(session.sub).first();

        if (!user) {
          return json({ ok: false, error: "کاربر پیدا نشد." }, 404);
        }

        const limit = Number(env.FREE_IMAGE_LIMIT || 15);

        const activeSub = await env.DB.prepare(`
          SELECT 1 AS active FROM subscriptions
          WHERE telegram_id=?
          AND status='active'
          AND (ends_at IS NULL OR ends_at > datetime('now'))
          LIMIT 1
        `).bind(session.sub).first();

        return json({
          ok: true,
          user,
          imageLimit: activeSub ? null : limit,
          premium: Boolean(activeSub)
        });
      }

      if (url.pathname === "/api/homework" && request.method === "GET") {
        const rows = await env.DB.prepare(`
          SELECT id, file_name, file_size, status, teacher_feedback, grade, created_at
          FROM homework_submissions
          WHERE student_telegram_id=?
          ORDER BY created_at DESC
          LIMIT 50
        `).bind(session.sub).all();

        return json({
          ok: true,
          submissions: rows.results || []
        });
      }

      if (url.pathname === "/api/homework" && request.method === "POST") {
        const form = await request.formData();
        const file = form.get("file");

        if (!(file instanceof File)) {
          return json({ ok: false, error: "فایلی انتخاب نشده است." }, 400);
        }

        if (!env.UPLOADS) {
          return json({
            ok: false,
            error: "بارگذاری فایل فعلاً فعال نیست."
          }, 503);
        }

        const maxBytes = Number(env.MAX_UPLOAD_MB || 10) * 1024 * 1024;

        if (!file.type.startsWith("image/")) {
          return json({
            ok: false,
            error: "در نسخه فعلی فقط فایل تصویری پذیرفته می‌شود."
          }, 415);
        }

        if (file.size <= 0 || file.size > maxBytes) {
          return json({
            ok: false,
            error: `حجم فایل باید کمتر از ${env.MAX_UPLOAD_MB || 10} مگابایت باشد.`
          }, 413);
        }

        const limit = Number(env.FREE_IMAGE_LIMIT || 15);

        const activeSub = await env.DB.prepare(`
          SELECT 1 AS active FROM subscriptions
          WHERE telegram_id=?
          AND status='active'
          AND (ends_at IS NULL OR ends_at > datetime('now'))
          LIMIT 1
        `).bind(session.sub).first();

        if (!activeSub) {
          const updated = await env.DB.prepare(`
            UPDATE users
            SET image_count=image_count+1, updated_at=datetime('now')
            WHERE telegram_id=? AND image_count < ?
            RETURNING image_count
          `).bind(session.sub, limit).first();

          if (!updated) {
            return json({
              ok: false,
              error: `سهمیه رایگان ${limit} تصویر شما تمام شده است.`
            }, 403);
          }
        }

        const id = crypto.randomUUID();
        const objectKey = `homework/${session.sub}/${id}`;

        try {
          await env.UPLOADS.put(objectKey, file.stream(), {
            httpMetadata: { contentType: file.type },
            customMetadata: {
              owner: session.sub,
              originalName: cleanFileName(file.name)
            }
          });

          await env.DB.prepare(`
            INSERT INTO homework_submissions
            (id, student_telegram_id, object_key, file_name, mime_type, file_size)
            VALUES (?, ?, ?, ?, ?, ?)
          `).bind(
            id,
            session.sub,
            objectKey,
            cleanFileName(file.name),
            file.type,
            file.size
          ).run();

        } catch (err) {
          if (!activeSub) {
            await env.DB.prepare(`
              UPDATE users
              SET image_count=MAX(image_count-1,0)
              WHERE telegram_id=?
            `).bind(session.sub).run();
          }
          throw err;
        }

        return json({
          ok: true,
          message: "تکلیف ثبت شد.",
          id
        }, 201);
      }

      return json({
        ok: false,
        error: "مسیر API پیدا نشد."
      }, 404);

    } catch (error) {
      console.error("Perspecta API error:", error);

      return json({
        ok: false,
        error: error instanceof Error
          ? error.message
          : "خطای داخلی سرور."
      }, 500);
    }
  }
};
