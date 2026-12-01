const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function base64url(value) {
  return btoa(value)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function randomToken(length = 64) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("").slice(0, length);
}

function uuid() {
  return crypto.randomUUID();
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (url.pathname === "/") {
      return new Response("Bela City API online", {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    if (url.pathname !== "/v1/game/session" || request.method !== "POST") {
      return json({ message: "Not found" }, 404);
    }

    const authorization = request.headers.get("Authorization") || "";
    if (!authorization.startsWith("Bearer ") || authorization.length <= 7) {
      return json({ message: "Authorization Bearer obrigatório" }, 401);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ message: "JSON inválido" }, 400);
    }

    const playerName = typeof body.playerName === "string" ? body.playerName.trim() : "";
    const deviceId = typeof body.deviceId === "string" ? body.deviceId.trim() : "";

    if (!playerName || !deviceId) {
      return json({ message: "playerName e deviceId são obrigatórios" }, 400);
    }

    // Este ticket tem o formato exigido pelo APK, mas ainda não é uma assinatura
    // compatível com o plugin SA-MP antigo. A compatibilidade do servidor precisa
    // ser confirmada nos logs ou no código/configuração do plugin.
    const header = base64url(JSON.stringify({ alg: "none", typ: "JWT" }));
    const payload = base64url(JSON.stringify({
      sub: playerName,
      deviceId,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 3600,
    }));
    const joinTicket = `${header}.${payload}.${randomToken(43)}`;

    return json({
      sessionId: uuid(),
      joinTicket,
      phoneAccessToken: randomToken(64),
      phoneAccessExpiresInSeconds: 3600,
    });
  },
};
