import { decodeBase64Flexible } from "../core/utils.js";
import { basicUrlValidation, newModel, parseTlsAndTransport } from "./common.js";

export function parseVmess(line, idx) {
  const model = newModel(line);
  model.id = `node-${idx + 1}`;
  model.protocol_type = "vmess";

  const raw = line.slice("vmess://".length);
  const decoded = decodeBase64Flexible(raw);
  if (!decoded) return { error: "VMess Base64 解码失败" };

  let payload;
  try {
    payload = JSON.parse(decoded);
  } catch {
    return { error: "VMess JSON 解析失败" };
  }

  model.display_name = payload.ps || "";
  model.server = payload.add || "";
  model.server_port = Number(payload.port);
  model.auth = {
    uuid: payload.id || "",
    alter_id: Number(payload.aid || 0),
    security: payload.scy || payload.type || "auto"
  };

  const queryLike = {
    type: payload.net || "tcp",
    path: payload.path || "",
    host: payload.host || "",
    security: payload.tls === "tls" ? "tls" : "",
    sni: payload.sni || "",
    alpn: payload.alpn || "",
    fp: payload.fp || "",
    serviceName: payload.serviceName || ""
  };
  model.extra.query = queryLike;
  parseTlsAndTransport(model, queryLike);

  const baseErr = basicUrlValidation(model);
  if (baseErr) return { error: baseErr };
  if (!model.auth.uuid) return { error: "VMess 缺少 UUID" };

  return { model };
}
