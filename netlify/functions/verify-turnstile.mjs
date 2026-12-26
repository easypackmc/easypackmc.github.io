function jsonResponse(body, status) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Content-Type": "application/json; charset=utf-8"
    }
  });
}

export default async function verifyTurnstile(request) {
  const requestUrl = new URL(request.url);
  let origin;
  try {
    origin = new URL(request.headers.get("Origin") || "");
  } catch {
    return jsonResponse({ success: false }, 403);
  }
  if (origin.origin !== requestUrl.origin) {
    return jsonResponse({ success: false }, 403);
  }

  const secret = process.env.0x4AAAAAAHCe5IgLjLTNkH1gRKv6cW4sAtY;
  if (typeof secret !== "string" || secret.length === 0) {
    return jsonResponse({ success: false }, 503);
  }

  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ success: false }, 400);
  }
  if (!payload || typeof payload.token !== "string" || payload.token.length === 0 || payload.token.length > 2048) {
    return jsonResponse({ success: false }, 400);
  }

  const formData = new URLSearchParams({ secret, response: payload.token });
  const verificationResponse = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: formData
  });
  if (!verificationResponse.ok) {
    return jsonResponse({ success: false }, 502);
  }

  let verification;
  try {
    verification = await verificationResponse.json();
  } catch {
    return jsonResponse({ success: false }, 502);
  }
  const valid = verification && verification.success === true
    && verification.hostname === requestUrl.hostname
    && verification.action === "easypack_access";
  return jsonResponse({ success: valid }, valid ? 200 : 403);
}

export const config = {
  path: "/api/verify-turnstile",
  method: ["POST"]
};
