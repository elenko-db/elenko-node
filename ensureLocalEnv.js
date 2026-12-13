/**
 * Ensure project .env exists with a strong SESSION_SECRET (local clone / first run).
 * Skips when SESSION_SECRET is already set in the process environment (e.g. production).
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const SESSION_SECRET_MIN_LEN = 32;
const ROOT = __dirname;
const ENV_PATH = path.join(ROOT, ".env");
const EXAMPLE_PATH = path.join(ROOT, "install", ".env.example");

function generateSessionSecret() {
  return crypto.randomBytes(32).toString("base64").replace(/[/+\n=]/g, "").slice(0, 48);
}

function sessionSecretFromProcessEnv() {
  const raw = process.env.SESSION_SECRET;
  if (raw == null) return "";
  const trimmed = String(raw).trim();
  if (trimmed.length < SESSION_SECRET_MIN_LEN) return "";
  return trimmed;
}

function readSessionSecretFromFileContent(content) {
  const m = /^SESSION_SECRET=(.*)$/m.exec(String(content || ""));
  if (!m) return "";
  const trimmed = String(m[1]).trim();
  if (trimmed.length < SESSION_SECRET_MIN_LEN) return "";
  return trimmed;
}

function upsertEnvLine(content, key, value) {
  let text = String(content || "");
  const line = `${key}=${value}`;
  const re = new RegExp(`^${key}=.*$`, "m");
  if (re.test(text)) return text.replace(re, line);
  if (text.length && !text.endsWith("\n")) text += "\n";
  return text + line + "\n";
}

function upsertSessionSecretLine(content, secret) {
  return upsertEnvLine(content, "SESSION_SECRET", secret);
}

/** When Compose/install inject COUCHDB_URL, mirror it into .env before dotenv runs (legacy override: true). */
function syncInjectedCouchDbUrl() {
  const injected = process.env.COUCHDB_URL;
  if (injected == null || String(injected).trim() === "") return false;
  const trimmed = String(injected).trim();
  let content = "";
  if (fs.existsSync(ENV_PATH)) {
    content = fs.readFileSync(ENV_PATH, "utf8");
  } else if (fs.existsSync(EXAMPLE_PATH)) {
    content = fs.readFileSync(EXAMPLE_PATH, "utf8");
  }
  const m = /^COUCHDB_URL=(.*)$/m.exec(content);
  const fileVal = m ? String(m[1]).trim() : "";
  if (fileVal === trimmed) return false;
  fs.writeFileSync(ENV_PATH, upsertEnvLine(content, "COUCHDB_URL", trimmed), "utf8");
  console.log("Elenko: synced COUCHDB_URL from environment into .env (Docker Compose / install).");
  return true;
}

function shouldAutoCreateSessionSecret() {
  if (sessionSecretFromProcessEnv()) return false;
  if (/^(1|true|yes)$/i.test(String(process.env.ELENKO_DISABLE_AUTO_SESSION_SECRET || "").trim())) {
    return false;
  }
  if (/^(1|true|yes)$/i.test(String(process.env.ELENKO_AUTO_SESSION_SECRET || "").trim())) {
    return true;
  }
  return String(process.env.NODE_ENV || "").trim().toLowerCase() !== "production";
}

function ensureLocalEnv() {
  if (process.env.CI && /^(1|true|yes)$/i.test(String(process.env.CI).trim())) {
    return { created: false, updated: false };
  }
  const couchSynced = syncInjectedCouchDbUrl();
  if (!shouldAutoCreateSessionSecret()) {
    return { created: false, updated: couchSynced };
  }

  if (fs.existsSync(ENV_PATH)) {
    const content = fs.readFileSync(ENV_PATH, "utf8");
    if (readSessionSecretFromFileContent(content)) {
      return { created: false, updated: couchSynced };
    }
    const secret = generateSessionSecret();
    fs.writeFileSync(ENV_PATH, upsertSessionSecretLine(content, secret), "utf8");
    console.log("Elenko: added SESSION_SECRET to .env (generated for this clone).");
    return { created: false, updated: true };
  }

  let template = "";
  if (fs.existsSync(ENV_PATH)) {
    template = fs.readFileSync(ENV_PATH, "utf8");
  } else if (fs.existsSync(EXAMPLE_PATH)) {
    template = fs.readFileSync(EXAMPLE_PATH, "utf8");
  }
  if (process.env.COUCHDB_URL && String(process.env.COUCHDB_URL).trim() !== "") {
    template = upsertEnvLine(template, "COUCHDB_URL", String(process.env.COUCHDB_URL).trim());
  }
  const secret = generateSessionSecret();
  fs.writeFileSync(ENV_PATH, upsertSessionSecretLine(template, secret), "utf8");
  console.log("Elenko: created .env from install/.env.example with a generated SESSION_SECRET.");
  return { created: true, updated: false };
}

module.exports = ensureLocalEnv;

if (require.main === module) {
  if (process.env.CI && /^(1|true|yes)$/i.test(String(process.env.CI).trim())) {
    process.exit(0);
  }
  ensureLocalEnv();
}