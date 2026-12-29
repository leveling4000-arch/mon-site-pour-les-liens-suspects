const http = require("node:http");
const fs = require("node:fs/promises");
const fsSync = require("node:fs");
const path = require("node:path");
const { isIP } = require("node:net");

const http = require("node:http");
const fs = require("node:fs/promises");
const fsSync = require("node:fs");
const path = require("node:path");
const { isIP } = require("node:net");

if (fsSync.existsSync(path.join(__dirname, ".env"))) {
    process.loadEnvFile(path.join(__dirname, ".env"));
}

const host = "0.0.0.0";
const port = Number(process.env.PORT || 3000);
const apiKey = process.env.VIRUSTOTAL_API_KEY;
const virusTotalApi = "https://www.virustotal.com/api/v3";
const root = __dirname;

const staticFiles = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/index.html": ["index.html", "text/html; charset=utf-8"],
  "/style.css": ["style.css", "text/css; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function sendJson(response, status, data) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  response.end(JSON.stringify(data));
}

async function readJson(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > 8192) {
      throw new HttpError(413, "La requête est trop volumineuse.");
    }
    chunks.push(buffer);
  }

  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "Le corps de la requête doit être un JSON valide.");
  }
}

function isPrivateIpv4(address) {
  const parts = address.split(".").map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return true;
  }

  const [first, second] = parts;
  return first === 0 || first === 10 || first === 127 ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168) || first >= 224;
}

function validateUrl(value) {
  if (typeof value !== "string" || value.length > 2048) {
    throw new HttpError(400, "Saisissez une URL valide de 2 048 caractères maximum.");
  }

  let url;
  try {
    url = new URL(value);
  } catch {
    throw new HttpError(400, "Saisissez une URL complète, par exemple https://exemple.com.");
  }

  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
    throw new HttpError(400, "Seules les URL HTTP ou HTTPS sans identifiants sont acceptées.");
  }

  const hostname = url.hostname.replace(/^\[|\]$/gu, "").toLowerCase();
  const ipVersion = isIP(hostname);
  const privateIpv6 = ipVersion === 6 &&
    (hostname === "::" || hostname === "::1" || /^(fc|fd|fe[89ab])/iu.test(hostname));
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    (ipVersion === 4 && isPrivateIpv4(hostname)) ||
    privateIpv6
  ) {
    throw new HttpError(400, "Les adresses locales ou privées ne sont pas envoyées à VirusTotal.");
  }

  return url.href;
}

async function virusTotalRequest(endpoint, options = {}) {
  const response = await fetch(`${virusTotalApi}${endpoint}`, {
    ...options,
    headers: {
      "x-apikey": apiKey,
      ...options.headers,
    },
    signal: AbortSignal.timeout(15000),
  });

  if (response.status === 401 || response.status === 403) {
    throw new HttpError(502, "La clé API VirusTotal est invalide ou n’a pas accès à cette fonction.");
  }
  if (response.status === 429) {
    throw new HttpError(429, "La limite de requêtes VirusTotal est atteinte. Réessayez plus tard.");
  }
  if (!response.ok) {
    throw new HttpError(502, `VirusTotal a refusé la requête (HTTP ${response.status}).`);
  }
  return response.json();
}

async function handleRequest(request, response) {
  const requestUrl = new URL(request.url, `http://${host}:${port}`);

  if (request.method === "POST" && requestUrl.pathname === "/api/analyze") {
    if (!apiKey) {
      throw new HttpError(503, "Ajoutez votre clé VirusTotal dans le fichier .env, puis redémarrez le serveur.");
    }

    const body = await readJson(request);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new HttpError(400, "La requête doit contenir un objet JSON avec une URL.");
    }
    const url = validateUrl(body.url);
    const form = new URLSearchParams({ url });
    const scan = await virusTotalRequest("/urls", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form,
    });
    const analysisId = scan.data && scan.data.id;

    if (typeof analysisId !== "string") {
      throw new HttpError(502, "VirusTotal n’a pas renvoyé d’identifiant d’analyse.");
    }

    const urlId = Buffer.from(url).toString("base64url");
    sendJson(response, 202, {
      analysisId,
      reportUrl: `https://www.virustotal.com/gui/url/${urlId}`,
    });
    return;
  }

  const analysisMatch = requestUrl.pathname.match(/^\/api\/analysis\/([A-Za-z0-9_-]{8,200})$/u);
  if (request.method === "GET" && analysisMatch) {
    if (!apiKey) {
      throw new HttpError(503, "Ajoutez votre clé VirusTotal dans le fichier .env, puis redémarrez le serveur.");
    }

    const result = await virusTotalRequest(`/analyses/${encodeURIComponent(analysisMatch[1])}`);
    const attributes = result.data && result.data.attributes;
    if (!attributes || typeof attributes.status !== "string") {
      throw new HttpError(502, "VirusTotal a renvoyé un résultat incomplet.");
    }

    sendJson(response, 200, {
      status: attributes.status,
      stats: attributes.stats || null,
    });
    return;
  }

  if (request.method !== "GET") {
    throw new HttpError(405, "Méthode non autorisée.");
  }

  const file = staticFiles[requestUrl.pathname];
  if (!file) {
    throw new HttpError(404, "Page introuvable.");
  }

  const content = await fs.readFile(path.join(root, file[0]));
  response.writeHead(200, {
    "Content-Type": file[1],
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  response.end(content);
}

const server = http.createServer((request, response) => {
  handleRequest(request, response).catch((error) => {
    const status = error instanceof HttpError ? error.status : 500;
    const message = error instanceof HttpError ? error.message : "Erreur interne du serveur.";
    if (!(error instanceof HttpError)) {
      console.error(error);
    }
    if (!response.headersSent) {
      sendJson(response, status, { error: message });
    } else {
      response.destroy();
    }
  });
});

server.listen(port, host, () => {
  if (!apiKey) {
    console.warn("VIRUSTOTAL_API_KEY absente : ajoutez votre clé dans .env pour activer l’analyse VirusTotal.");
  } else {
    console.log("Clé VirusTotal chargée depuis l’environnement (valeur masquée).");
  }
  console.log(`Vigie est disponible sur http://${host}:${port}`);
});
