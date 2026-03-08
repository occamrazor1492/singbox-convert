import { basicUrlValidation, fillCommonFromURL, newModel, parseAsURL, parseTlsAndTransport } from "./common.js";

export function parseVless(line, idx) {
  const model = newModel(line);
  const url = parseAsURL(line);
  fillCommonFromURL(model, url, idx);
  model.auth = { uuid: url.username };
  parseTlsAndTransport(model, model.extra.query);

  const baseErr = basicUrlValidation(model);
  if (baseErr) return { error: baseErr };
  if (!model.auth.uuid) return { error: "缺少 UUID" };
  if (model.reality.enabled && !model.reality.public_key) {
    return { error: "REALITY 缺少 public_key" };
  }
  if (line.toLowerCase().includes("vision") && !model.flow) {
    return { error: "Vision 缺少 flow" };
  }

  return { model };
}
