import { decodeBase64Flexible } from "../core/utils.js";
import { basicUrlValidation, fillCommonFromURL, newModel, parseAsURL } from "./common.js";

function parseUserInfo(url) {
  if (url.username && url.password) {
    return { method: url.username, password: url.password };
  }

  if (url.username && !url.password) {
    const decoded = decodeBase64Flexible(url.username);
    if (decoded && decoded.includes(":")) {
      const i = decoded.indexOf(":");
      return { method: decoded.slice(0, i), password: decoded.slice(i + 1) };
    }
  }
  return { method: "", password: "" };
}

export function parseShadowsocks(line, idx) {
  const model = newModel(line);
  const url = parseAsURL(line);
  fillCommonFromURL(model, url, idx);
  model.auth = parseUserInfo(url);
  model.transport = { type: "tcp" };

  const baseErr = basicUrlValidation(model);
  if (baseErr) return { error: baseErr };
  if (!model.auth.method || !model.auth.password) {
    return { error: "Shadowsocks 缺少 method 或 password" };
  }

  return { model };
}
