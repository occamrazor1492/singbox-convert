import {
  createNodeModel,
  getRemarkFromHash,
  parseQuery,
  safeDecodeURIComponent
} from "../core/model.js";
import { isValidPort } from "../core/utils.js";

export function parseAsURL(line) {
  return new URL(line);
}

export function fillCommonFromURL(model, url, idx) {
  model.id = `node-${idx + 1}`;
  model.protocol_type = url.protocol.replace(":", "");
  model.server = url.hostname;
  model.server_port = Number(url.port);
  model.display_name = getRemarkFromHash(url.hash);
  model.extra.query = parseQuery(url.search);
  model.extra.raw_userinfo = url.username ? `${url.username}:${url.password}` : "";
}

export function parseTlsAndTransport(model, query) {
  model.transport = {
    type: query.type || query.network || "tcp",
    path: safeDecodeURIComponent(query.path || ""),
    host: query.host || query.sni || "",
    service_name: query.serviceName || query.service_name || "",
    packet_encoding: query.packetEncoding || query.packet_encoding || ""
  };

  const tlsEnabled = query.security === "tls" || query.tls === "1" || query.security === "reality";
  model.tls = {
    enabled: tlsEnabled,
    server_name: query.sni || query.serverName || "",
    alpn: query.alpn ? query.alpn.split(",").map((x) => x.trim()).filter(Boolean) : [],
    insecure: query.allowInsecure === "1" || query.insecure === "1",
    fingerprint: query.fp || query.fingerprint || ""
  };

  if (query.security === "reality") {
    model.reality = {
      enabled: true,
      public_key: query.pbk || query.publicKey || query.public_key || "",
      short_id: query.sid || query.shortId || query.short_id || ""
    };
  }

  model.flow = query.flow || "";
}

export function basicUrlValidation(model) {
  if (!model.server) {
    return "缺少服务器地址";
  }
  if (!isValidPort(model.server_port)) {
    return "端口无效或缺失";
  }
  return "";
}

export function newModel(line) {
  return createNodeModel(line);
}
