import { looksLikeHost, isValidPort } from "./utils.js";

export function validateConvertible(model) {
  if (!looksLikeHost(model.server)) {
    return "地址格式非法";
  }
  if (!isValidPort(model.server_port)) {
    return "端口格式非法";
  }

  if (model.protocol_type === "vless") {
    if (!model.auth.uuid) return "VLESS 缺少 UUID";
    if (model.reality.enabled && !model.reality.public_key) {
      return "REALITY 缺少 public_key";
    }
  }

  if (model.protocol_type === "vmess" && !model.auth.uuid) {
    return "VMess 缺少 UUID";
  }

  if (model.protocol_type === "trojan" && !model.auth.password) {
    return "Trojan 缺少密码";
  }

  if (model.protocol_type === "ss" && (!model.auth.method || !model.auth.password)) {
    return "SS 缺少 method/password";
  }

  if (model.protocol_type === "tuic" && (!model.auth.uuid || !model.auth.password)) {
    return "TUIC 缺少 uuid/password";
  }

  return "";
}
