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

function upsertSessionSecretLine(content, secret) {
  let text = String(content || "");
  const line = `SESSION_SECRET=${secret}`;
  if (/^SESSION_SECRET=/m.test(text)) {
    return text.replace(/^SESSION_SECRET=.*$/m, line);
  }
  if (text.length && !text.endsWith("\n")) text += "\n";
  return text + line + "\n";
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
  if (!shouldAutoCreateSessionSecret()) return { created: false, updated: false };

  if (fs.existsSync(ENV_PATH)) {
    const content = fs.readFileSync(ENV_PATH, "utf8");
    if (readSessionSecretFromFileContent(content)) {
      return { created: false, updated: false };
    }
    const secret = generateSessionSecret();
    fs.writeFileSync(ENV_PATH, upsertSessionSecretLine(content, secret), "utf8");
    console.log("Elenko: added SESSION_SECRET to .env (generated for this clone).");
    return { created: false, updated: true };
  }

  let template = "";
  if (fs.existsSync(EXAMPLE_PATH)) {
    template = fs.readFileSync(EXAMPLE_PATH, "utf8");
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