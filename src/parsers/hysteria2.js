import { basicUrlValidation, fillCommonFromURL, newModel, parseAsURL, parseTlsAndTransport } from "./common.js";

export function parseHysteria2(line, idx) {
  const model = newModel(line);
  const url = parseAsURL(line);
  fillCommonFromURL(model, url, idx);

  model.protocol_type = "hysteria2";
  model.auth = { password: url.username || model.extra.query.auth || "" };
  parseTlsAndTransport(model, model.extra.query);
  model.extra.obfs = model.extra.query.obfs || "";
  model.extra.obfs_password = model.extra.query.obfs-password || model.extra.query.obfs_password || "";

  const baseErr = basicUrlValidation(model);
  if (baseErr) return { error: baseErr };
  if (!model.auth.password) return { error: "Hysteria2 缺少认证密码" };

  return { model };
}
