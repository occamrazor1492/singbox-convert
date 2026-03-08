import { basicUrlValidation, fillCommonFromURL, newModel, parseAsURL, parseTlsAndTransport } from "./common.js";

export function parseTrojan(line, idx) {
  const model = newModel(line);
  const url = parseAsURL(line);
  fillCommonFromURL(model, url, idx);
  model.auth = { password: url.username };
  parseTlsAndTransport(model, model.extra.query);

  const baseErr = basicUrlValidation(model);
  if (baseErr) return { error: baseErr };
  if (!model.auth.password) return { error: "缺少 Trojan 密码" };

  return { model };
}
