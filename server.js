const http = require("http");
const fs = require("fs");
const fsp = require("fs/promises");
const path = require("path");
const { URL } = require("url");

const rootDir = __dirname;
const dataDir = path.join(rootDir, "data");
const usersPath = path.join(dataDir, "users.json");
const otpsPath = path.join(dataDir, "otps.json");
const env = loadEnv(path.join(rootDir, ".env"));

const PORT = Number(env.PORT || 3000);
const OTP_EXPIRY_MINUTES = Number(env.OTP_EXPIRY_MINUTES || 5);
const MAX_SENDS_PER_HOUR = 5;
const MAX_VERIFY_ATTEMPTS = 5;

function loadEnv(filePath) {
  const values = {};
  if (!fs.existsSync(filePath)) return values;
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
    const index = trimmed.indexOf("=");
    values[trimmed.slice(0, index).trim()] = trimmed.slice(index + 1).trim();
  }
  return values;
}

async function ensureDataFiles() {
  await fsp.mkdir(dataDir, { recursive: true });
  await ensureJson(usersPath, []);
  await ensureJson(otpsPath, []);
}

async function ensureJson(filePath, fallback) {
  try { await fsp.access(filePath); }
  catch { await fsp.writeFile(filePath, JSON.stringify(fallback, null, 2)); }
}

async function readJson(filePath, fallback) {
  try {
    const raw = await fsp.readFile(filePath, "utf8");
    return raw.trim() ? JSON.parse(raw) : fallback;
  } catch { return fallback; }
}

async function writeJson(filePath, data) {
  await fsp.writeFile(filePath, JSON.stringify(data, null, 2));
}

function normalizePhone(phone) { return String(phone || "").replace(/\D/g, "").slice(-10); }
function isValidPhone(phone) { return /^[6-9]\d{9}$/.test(phone); }
function generateOtp() { return String(Math.floor(100000 + Math.random() * 900000)); }
function publicUser(user) {
  if (!user) return null;
  return { name: user.name, phone: user.phone, address: user.address };
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type"
  });
  res.end(JSON.stringify(payload));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => { body += chunk; if (body.length > 100000) { req.destroy(); reject(new Error("Request too large.")); } });
    req.on("end", () => { if (!body.trim()) return resolve({}); try { resolve(JSON.parse(body)); } catch { reject(new Error("Invalid JSON.")); } });
    req.on("error", reject);
  });
}

async function sendFast2SmsOtp(phone, otp) {
  const apiKey = env.FAST2SMS_API_KEY;
  const otpId = env.FAST2SMS_OTP_ID;
  if (!apiKey || !otpId || apiKey.includes("put_your") || otpId.includes("put_your")) {
    const error = new Error("Fast2SMS API key and OTP template ID are not configured in .env.");
    error.status = 500; throw error;
  }
  const response = await fetch("https://www.fast2sms.com/dev/otp/send", {
    method: "POST",
    headers: { authorization: apiKey, "Content-Type": "application/json" },
    body: JSON.stringify({ mobile: phone, otp, otp_id: otpId, otp_expiry: OTP_EXPIRY_MINUTES, otp_length: 6 })
  });
  const text = await response.text();
  let payload = {};
  try { payload = text ? JSON.parse(text) : {}; } catch { payload = { message: text }; }
  if (!response.ok || payload.return === false) {
    const error = new Error(payload.message || "Fast2SMS could not send OTP.");
    error.status = 502; throw error;
  }
  return payload;
}

async function storeOtp(phone, purpose, otp) {
  const now = Date.now();
  const otps = await readJson(otpsPath, []);
  const recentSends = otps.filter(e => e.phone === phone && e.createdAt > now - 3600000);
  if (recentSends.length >= MAX_SENDS_PER_HOUR) {
    const error = new Error("Too many OTP requests. Try again later."); error.status = 429; throw error;
  }
  const active = otps.filter(e => !(e.phone === phone && e.purpose === purpose));
  active.push({ phone, purpose, otp, attempts: 0, createdAt: now, expiresAt: now + OTP_EXPIRY_MINUTES * 60000 });
  await writeJson(otpsPath, active);
}

async function verifyOtp(phone, purpose, otp) {
  const otps = await readJson(otpsPath, []);
  const index = otps.findIndex(e => e.phone === phone && e.purpose === purpose);
  if (index === -1) return { ok: false, message: "Please request an OTP first." };
  const entry = otps[index];
  if (Date.now() > entry.expiresAt) { otps.splice(index, 1); await writeJson(otpsPath, otps); return { ok: false, message: "OTP expired. Request a new one." }; }
  if (entry.attempts >= MAX_VERIFY_ATTEMPTS) { otps.splice(index, 1); await writeJson(otpsPath, otps); return { ok: false, message: "Too many wrong attempts. Request a new OTP." }; }
  if (entry.otp !== String(otp || "").trim()) { entry.attempts += 1; await writeJson(otpsPath, otps); return { ok: false, message: "Invalid OTP. Please check and try again." }; }
  otps.splice(index, 1); await writeJson(otpsPath, otps); return { ok: true };
}

async function handleSendOtp(req, res) {
  const body = await readBody(req);
  const phone = normalizePhone(body.phone);
  const purpose = String(body.purpose || "").trim();
  if (!isValidPhone(phone)) return sendJson(res, 400, { message: "Enter a valid 10-digit Indian mobile number." });
  if (!["login","signup"].includes(purpose)) return sendJson(res, 400, { message: "Invalid OTP purpose." });
  const users = await readJson(usersPath, []);
  const exists = users.some(u => u.phone === phone);
  if (purpose === "login" && !exists) return sendJson(res, 404, { message: "Please sign up first." });
  if (purpose === "signup" && exists) return sendJson(res, 409, { message: "Phone already registered. Please login." });
  const otp = generateOtp();
  await storeOtp(phone, purpose, otp);
  await sendFast2SmsOtp(phone, otp);
  sendJson(res, 200, { message: "OTP sent successfully to your phone." });
}

async function handleSignup(req, res) {
  const body = await readBody(req);
  const name = String(body.name || "").trim();
  const phone = normalizePhone(body.phone);
  const address = String(body.address || "").trim();
  const otp = String(body.otp || "").trim();
  if (name.length < 2) return sendJson(res, 400, { message: "Please enter your full name." });
  if (!isValidPhone(phone)) return sendJson(res, 400, { message: "Enter a valid 10-digit mobile number." });
  if (address.length < 8) return sendJson(res, 400, { message: "Please enter your complete address." });
  if (!/^\d{6}$/.test(otp)) return sendJson(res, 400, { message: "Enter the 6-digit OTP." });
  const users = await readJson(usersPath, []);
  if (users.some(u => u.phone === phone)) return sendJson(res, 409, { message: "Phone already registered. Please login." });
  const verified = await verifyOtp(phone, "signup", otp);
  if (!verified.ok) return sendJson(res, 400, { message: verified.message });
  const user = { name, phone, address, createdAt: new Date().toISOString() };
  users.push(user); await writeJson(usersPath, users);
  sendJson(res, 200, { message: "Account created successfully.", user: publicUser(user) });
}

async function handleLogin(req, res) {
  const body = await readBody(req);
  const phone = normalizePhone(body.phone);
  const otp = String(body.otp || "").trim();
  if (!isValidPhone(phone)) return sendJson(res, 400, { message: "Enter a valid 10-digit mobile number." });
  if (!/^\d{6}$/.test(otp)) return sendJson(res, 400, { message: "Enter the 6-digit OTP." });
  const users = await readJson(usersPath, []);
  const user = users.find(u => u.phone === phone);
  if (!user) return sendJson(res, 404, { message: "Please sign up first." });
  const verified = await verifyOtp(phone, "login", otp);
  if (!verified.ok) return sendJson(res, 400, { message: verified.message });
  sendJson(res, 200, { message: "Logged in successfully.", user: publicUser(user) });
}

function contentTypeFor(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return {".html":"text/html; charset=utf-8",".css":"text/css",".js":"application/javascript",".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".webp":"image/webp",".svg":"image/svg+xml"}[ext] || "application/octet-stream";
}

function serveStatic(req, res, url) {
  const blocked = ["/data/","/.env","/server.js","/package.json"];
  if (blocked.some(b => url.pathname === b || url.pathname.startsWith(b))) { res.writeHead(404); return res.end("Not found"); }
  const reqPath = decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname);
  const filePath = path.normalize(path.join(rootDir, reqPath));
  if (!filePath.startsWith(rootDir)) { res.writeHead(403); return res.end("Forbidden"); }
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404); return res.end("Not found"); }
    res.writeHead(200, { "Content-Type": contentTypeFor(filePath) }); res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  if (req.method === "OPTIONS") return sendJson(res, 200, {});
  try {
    if (req.method === "POST" && url.pathname === "/api/auth/send-otp") return await handleSendOtp(req, res);
    if (req.method === "POST" && url.pathname === "/api/auth/signup") return await handleSignup(req, res);
    if (req.method === "POST" && url.pathname === "/api/auth/login") return await handleLogin(req, res);
    if (req.method === "GET") return serveStatic(req, res, url);
    sendJson(res, 405, { message: "Method not allowed." });
  } catch (err) {
    sendJson(res, err.status || 500, { message: err.message || "Server error." });
  }
});

ensureDataFiles().then(() => {
  server.listen(PORT, () => console.log(`Varsha Agro Products running at http://localhost:${PORT}`));
});