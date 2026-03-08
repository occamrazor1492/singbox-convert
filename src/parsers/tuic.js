import { basicUrlValidation, fillCommonFromURL, newModel, parseAsURL } from "./common.js";

export function parseTuic(line, idx) {
  const model = newModel(line);
  const url = parseAsURL(line);
  fillCommonFromURL(model, url, idx);

  model.protocol_type = "tuic";
  model.auth = {
    uuid: url.username || "",
    password: url.password || ""
  };
  model.tls = {
    enabled: true,
    server_name: model.extra.query.sni || "",
    alpn: model.extra.query.alpn ? model.extra.query.alpn.split(",") : [],
    insecure: model.extra.query.allow_insecure === "1" || model.extra.query.insecure === "1"
  };

  const baseErr = basicUrlValidation(model);
  if (baseErr) return { error: baseErr };
  if (!model.auth.uuid || !model.auth.password) {
    return { error: "TUIC 缺少 uuid 或 password" };
  }

  return { model };
}
