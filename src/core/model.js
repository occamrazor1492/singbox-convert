export const TARGET_SINGBOX_VERSION = "1.10.x";

export const SUPPORTED_PROTOCOLS = new Set([
  "vless",
  "vmess",
  "trojan",
  "ss",
  "hysteria2",
  "tuic",
  "anytls"
]);

export function createNodeModel(input) {
  return {
    id: "",
    display_name: "",
    protocol_type: "",
    server: "",
    server_port: 0,
    auth: {},
    transport: {},
    tls: {},
    reality: {},
    flow: "",
    extra: {},
    raw_input: input
  };
}

export function sanitizeTagPart(value) {
  return String(value || "node")
    .trim()
    .replace(/[^a-zA-Z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 36) || "node";
}

export function parseLines(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter(Boolean);
}

export function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function parseQuery(search) {
  const out = {};
  const s = search.startsWith("?") ? search.slice(1) : search;
  const params = new URLSearchParams(s);
  for (const [k, v] of params.entries()) {
    out[k] = v;
  }
  return out;
}

export function getRemarkFromHash(hash) {
  if (!hash) return "";
  return safeDecodeURIComponent(hash.startsWith("#") ? hash.slice(1) : hash);
}

export function genDefaultName(protocol, index) {
  return `${protocol.toUpperCase()}-${index + 1}`;
}
