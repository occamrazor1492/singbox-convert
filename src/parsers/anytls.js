import { basicUrlValidation, fillCommonFromURL, newModel, parseAsURL } from "./common.js";

export function parseAnytls(line, idx) {
  const model = newModel(line);
  const url = parseAsURL(line);
  fillCommonFromURL(model, url, idx);

  model.protocol_type = "anytls";
  model.auth = { password: url.username || "" };
  model.tls = {
    enabled: true,
    server_name: model.extra.query.sni || "",
    insecure: model.extra.query.insecure === "1"
  };

  const baseErr = basicUrlValidation(model);
  if (baseErr) return { error: baseErr };
  if (!model.auth.password) return { error: "AnyTLS 缺少密码" };

  return { model };
}
