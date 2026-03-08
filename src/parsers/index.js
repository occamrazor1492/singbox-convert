import { parseVless } from "./vless.js";
import { parseVmess } from "./vmess.js";
import { parseTrojan } from "./trojan.js";
import { parseShadowsocks } from "./ss.js";
import { parseHysteria2 } from "./hysteria2.js";
import { parseTuic } from "./tuic.js";
import { parseAnytls } from "./anytls.js";
import { SUPPORTED_PROTOCOLS, genDefaultName } from "../core/model.js";

function extractScheme(line) {
  const i = line.indexOf("://");
  if (i < 1) return "";
  return line.slice(0, i).toLowerCase();
}

const PARSERS = {
  vless: parseVless,
  vmess: parseVmess,
  trojan: parseTrojan,
  ss: parseShadowsocks,
  hysteria2: parseHysteria2,
  hy2: parseHysteria2,
  tuic: parseTuic,
  anytls: parseAnytls
};

export function parseNodeLine(line, index) {
  const scheme = extractScheme(line);
  if (!SUPPORTED_PROTOCOLS.has(scheme) && scheme !== "hy2") {
    return {
      ok: false,
      error: `协议不支持或无法识别: ${scheme || "(空)"}`,
      protocol: scheme || "unknown"
    };
  }

  const parser = PARSERS[scheme];
  if (!parser) {
    return {
      ok: false,
      error: `协议已识别但未实现解析器: ${scheme}`,
      protocol: scheme
    };
  }

  try {
    const { model, error } = parser(line, index);
    if (error) {
      return { ok: false, error, protocol: scheme };
    }
    if (!model.display_name) {
      model.display_name = genDefaultName(model.protocol_type, index);
    }
    return { ok: true, model };
  } catch (err) {
    return {
      ok: false,
      error: `分享链接格式非法或解析异常: ${String(err.message || err)}`,
      protocol: scheme
    };
  }
}
