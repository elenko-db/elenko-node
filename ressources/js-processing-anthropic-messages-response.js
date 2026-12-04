// Elenko JS Processing — Anthropic Messages API (Claude)
//
// Flow: Call API (Forward; clear Response start/end on the API doc) → this script → Update current entry.
//
// Uses input._lastApiBody or input.lastApiResponse.body (full JSON from pipeline).
// Do NOT write output[RESPONSE] — use output.RESPONSE = text (RESPONSE must be quoted as a string key).

var responseField = "RESPONSE";

function readRawBody(inp) {
  if (inp._lastApiBody != null && String(inp._lastApiBody).trim() !== "") {
    return inp._lastApiBody;
  }
  var lap = inp.lastApiResponse;
  if (lap && lap.body != null && String(lap.body).trim() !== "") {
    return lap.body;
  }
  return "";
}

function extractAnthropicJsonText(payload) {
  if (!payload || typeof payload !== "object") {
    return "";
  }
  var parts = [];
  var content = payload.content;
  if (!Array.isArray(content)) {
    return "";
  }
  for (var i = 0; i < content.length; i++) {
    var block = content[i];
    if (!block || typeof block !== "object") {
      continue;
    }
    var blockType = block.type != null ? String(block.type).toLowerCase() : "";
    if (blockType === "text" && block.text != null) {
      parts.push(String(block.text));
    }
  }
  return parts.join("\n\n").trim();
}

function resolveAssistantText(inp) {
  var raw = readRawBody(inp);
  if (raw === "" || raw == null) {
    return { text: "", source: "missing" };
  }
  if (typeof raw === "object") {
    var fromObj = extractAnthropicJsonText(raw);
    return fromObj ? { text: fromObj, source: "anthropic-json-object" } : { text: "", source: "object-unrecognized" };
  }
  var s = String(raw);
  var trimmed = s.trim();
  if (!trimmed) {
    return { text: "", source: "empty" };
  }
  if (trimmed.charAt(0) === "{" || trimmed.charAt(0) === "[") {
    try {
      var payload = JSON.parse(s);
      var fromJson = extractAnthropicJsonText(payload);
      if (fromJson) {
        return { text: fromJson, source: "anthropic-json" };
      }
    } catch (e) {
      // fall through
    }
  }
  return { text: trimmed, source: "plain-body" };
}

var result = resolveAssistantText(input);
var text = result.text;

if (result.source === "missing") {
  output._writeLog({
    level: "error",
    stage: "anthropic-parse",
    message: "No API body — deploy latest Elenko, use Forward API step, then script; check input._lastApiBody",
  });
} else if (!text) {
  output._writeLog({
    level: "warn",
    stage: "anthropic-parse",
    message: "No type=text blocks (web-search-only reply?)",
    source: result.source,
  });
} else {
  output._writeLog({
    stage: "anthropic-parse",
    ok: true,
    source: result.source,
    chars: text.length,
  });
}

output[responseField] = text;