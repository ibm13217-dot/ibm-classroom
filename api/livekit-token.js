const crypto = require("crypto");

const PROJECT_ID = "ibm-classroom-2bce4";
const CERT_URL = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";
let certCache = { expiresAt: 0, certs: null };

function decodePart(value) {
  return JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
}

async function verifyFirebaseToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid sign-in token");
  const header = decodePart(parts[0]);
  const payload = decodePart(parts[1]);
  if (header.alg !== "RS256" || !header.kid) throw new Error("Invalid sign-in token");

  if (!certCache.certs || Date.now() >= certCache.expiresAt) {
    const response = await fetch(CERT_URL);
    if (!response.ok) throw new Error("Could not verify sign-in");
    const certs = await response.json();
    const cacheControl = response.headers.get("cache-control") || "";
    const maxAge = Number((cacheControl.match(/max-age=(\d+)/) || [])[1] || 300);
    certCache = { certs, expiresAt: Date.now() + maxAge * 1000 };
  }

  const cert = certCache.certs[header.kid];
  if (!cert) throw new Error("Invalid sign-in certificate");
  const verifier = crypto.createVerify("RSA-SHA256");
  verifier.update(parts[0] + "." + parts[1]);
  verifier.end();
  if (!verifier.verify(cert, Buffer.from(parts[2], "base64url"))) {
    throw new Error("Invalid sign-in token");
  }

  const now = Math.floor(Date.now() / 1000);
  if (payload.aud !== PROJECT_ID ||
      payload.iss !== "https://securetoken.google.com/" + PROJECT_ID ||
      typeof payload.sub !== "string" || !payload.sub ||
      payload.exp <= now || payload.iat > now + 60 ||
      !payload.auth_time || payload.auth_time > now + 60) {
    throw new Error("Sign-in token expired or invalid");
  }
  return payload;
}

function base64url(value) {
  return Buffer.from(value).toString("base64url");
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Use POST" });
  }

  const apiKey = process.env.LIVEKIT_API_KEY;
  const apiSecret = process.env.LIVEKIT_API_SECRET;
  if (!apiKey || !apiSecret) {
    return res.status(500).json({ error: "Calling service is not configured yet" });
  }

  try {
    const authorization = req.headers.authorization || "";
    const match = authorization.match(/^Bearer\s+(.+)$/i);
    if (!match) return res.status(401).json({ error: "Please sign in again" });

    const user = await verifyFirebaseToken(match[1]);
    const groupId = String((req.body && req.body.groupId) || "").trim();
    if (!/^[A-Za-z0-9_-]{1,150}$/.test(groupId)) {
      return res.status(400).json({ error: "Invalid study group" });
    }
    const groupResponse = await fetch(
      "https://firestore.googleapis.com/v1/projects/" + PROJECT_ID +
      "/databases/(default)/documents/studentGroups/" + encodeURIComponent(groupId),
      { headers: { Authorization: "Bearer " + match[1] } }
    );
    if (!groupResponse.ok) return res.status(403).json({ error: "Study group not found or access denied" });
    const group = await groupResponse.json();
    const members = (((group.fields || {}).memberUids || {}).arrayValue || {}).values || [];
    if (!members.some(item => item.stringValue === user.sub)) {
      return res.status(403).json({ error: "You are not a member of this study group" });
    }
    const room = "ibm-group-" + groupId;

    const now = Math.floor(Date.now() / 1000);
    const header = { alg: "HS256", typ: "JWT" };
    const payload = {
      iss: apiKey,
      sub: user.sub,
      nbf: now - 5,
      iat: now,
      exp: now + 60 * 60,
      video: {
        room,
        roomJoin: true,
        canPublish: true,
        canSubscribe: true,
        canPublishData: true
      }
    };
    const unsigned = base64url(JSON.stringify(header)) + "." + base64url(JSON.stringify(payload));
    const signature = crypto.createHmac("sha256", apiSecret).update(unsigned).digest("base64url");
    const token = unsigned + "." + signature;

    return res.status(200).json({
      token,
      url: process.env.LIVEKIT_URL || ""
    });
  } catch (error) {
    console.error("LiveKit token error:", error.message);
    return res.status(401).json({ error: "Could not verify your sign-in. Please log in again." });
  }
};
