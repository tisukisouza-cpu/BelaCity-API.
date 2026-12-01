
import http from "node:http";
import crypto from "node:crypto";
import { OAuth2Client } from "google-auth-library";

const PORT = process.env.PORT || 3000;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;
const TICKET_SECRET = process.env.TICKET_SECRET;

const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

function json(res, data, status = 200) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
  });

  res.end(JSON.stringify(data));
}

function randomToken(length = 64) {
  return crypto.randomBytes(length).toString("hex").slice(0, length);
}

function createTicket(payload) {
  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" })
  ).toString("base64url");

  const body = Buffer.from(
    JSON.stringify(payload)
  ).toString("base64url");

  const unsigned = `${header}.${body}`;

  const signature = crypto
    .createHmac("sha256", TICKET_SECRET)
    .update(unsigned)
    .digest("base64url");

  return `${unsigned}.${signature}`;
}

async function readBody(req) {
  let data = "";

  for await (const chunk of req) {
    data += chunk;

    if (data.length > 100000) {
      throw new Error("Requisição muito grande");
    }
  }

  return JSON.parse(data);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
    });
    return res.end();
  }

  if (url.pathname === "/") {
    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
    });
    return res.end("Bela City API online");
  }

  if (url.pathname !== "/v1/game/session" || req.method !== "POST") {
    return json(res, { message: "Not found" }, 404);
  }

  if (!GOOGLE_CLIENT_ID || !TICKET_SECRET || TICKET_SECRET.length < 32) {
    return json(res, {
      message: "API não configurada corretamente"
    }, 503);
  }

  try {
    const authorization = req.headers.authorization || "";

    if (!authorization.startsWith("Bearer ")) {
      return json(res, {
        message: "Token Google obrigatório"
      }, 401);
    }

    const googleToken = authorization.slice(7).trim();

    if (!googleToken) {
      return json(res, {
        message: "Token Google vazio"
      }, 401);
    }

    const ticket = await googleClient.verifyIdToken({
      idToken: googleToken,
      audience: GOOGLE_CLIENT_ID,
    });

    const googleUser = ticket.getPayload();

    if (!googleUser || !googleUser.sub) {
      return json(res, {
        message: "Conta Google inválida"
      }, 401);
    }

    const body = await readBody(req);

    const playerName =
      typeof body.playerName === "string"
        ? body.playerName.trim()
        : "";

    const deviceId =
      typeof body.deviceId === "string"
        ? body.deviceId.trim()
        : "";

    if (!playerName || !deviceId) {
      return json(res, {
        message: "playerName e deviceId são obrigatórios"
      }, 400);
    }

    const now = Math.floor(Date.now() / 1000);

    const joinTicket = createTicket({
      sub: playerName,
      googleId: googleUser.sub,
      deviceId,
      iat: now,
      exp: now + 3600,
    });

    return json(res, {
      sessionId: crypto.randomUUID(),
      joinTicket,
      phoneAccessToken: randomToken(64),
      phoneAccessExpiresInSeconds: 3600,
    });

  } catch (error) {
    console.error("Erro na sessão:", error.message);

    return json(res, {
      message: "Não foi possível validar a sessão"
    }, 401);
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Bela City API rodando na porta ${PORT}`);
});
