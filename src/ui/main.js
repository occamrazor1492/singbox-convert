import { parseLines } from "../core/model.js";
import { parseNodeLine } from "../parsers/index.js";
import { validateConvertible } from "../core/validator.js";
import { buildDeployGuide, generateSingboxConfig } from "../generators/singbox.js";

const el = {
  input: document.getElementById("node-input"),
  listen: document.getElementById("listen-address"),
  startPort: document.getElementById("start-port"),
  user: document.getElementById("socks-user"),
  pass: document.getElementById("socks-pass"),
  udp: document.getElementById("udp-enabled"),
  generate: document.getElementById("generate-btn"),
  dlCfg: document.getElementById("download-config-btn"),
  cpCfg: document.getElementById("copy-config-btn"),
  cpGuide: document.getElementById("copy-guide-btn"),
  summary: document.getElementById("summary"),
  successBody: document.getElementById("success-body"),
  failureList: document.getElementById("failure-list"),
  cfg: document.getElementById("config-output"),
  guide: document.getElementById("guide-output")
};

let latestConfigText = "";

function renderSummary(total, success, failed) {
  el.summary.textContent = `总输入 ${total} 条，成功 ${success} 条，失败 ${failed} 条。输出模式：单文件（汇总 config.json）`;
}

function renderSuccessRows(nodes) {
  el.successBody.innerHTML = "";
  nodes.forEach((n, i) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${i + 1}</td>
      <td>${escapeHtml(n.display_name)}</td>
      <td>${escapeHtml(n.protocol_type)}</td>
      <td>${escapeHtml(`${n.server}:${n.server_port}`)}</td>
      <td>${escapeHtml(`${n.__mapped.listen}:${n.__mapped.port}`)}</td>
      <td>${escapeHtml(`${n.__mapped.username}/${n.__mapped.password}`)}</td>
      <td>${n.__mapped.udp ? "是" : "否"}</td>
    `;
    el.successBody.appendChild(tr);
  });
}

function renderFailures(failures) {
  el.failureList.innerHTML = "";
  failures.forEach((f) => {
    const li = document.createElement("li");
    li.textContent = `第 ${f.line} 条失败 | ${f.reason} | 输入: ${f.raw.slice(0, 120)}`;
    el.failureList.appendChild(li);
  });
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function validateSettings() {
  const startPort = Number(el.startPort.value);
  if (!Number.isInteger(startPort) || startPort < 1 || startPort > 65535) {
    throw new Error("起始端口必须在 1-65535 之间");
  }
  if (!el.user.value.trim() || !el.pass.value.trim()) {
    throw new Error("用户名和密码不能为空");
  }
  if (!el.listen.value.trim()) {
    throw new Error("监听地址不能为空");
  }

  return {
    listen: el.listen.value.trim(),
    startPort,
    username: el.user.value.trim(),
    password: el.pass.value.trim(),
    udp: el.udp.checked
  };
}

function handleGenerate() {
  try {
    const lines = parseLines(el.input.value);
    const settings = validateSettings();

    const success = [];
    const failures = [];

    lines.forEach((line, i) => {
      const parsed = parseNodeLine(line, i);
      if (!parsed.ok) {
        failures.push({ line: i + 1, reason: parsed.error, raw: line });
        return;
      }

      const err = validateConvertible(parsed.model);
      if (err) {
        failures.push({ line: i + 1, reason: err, raw: line });
        return;
      }

      success.push(parsed.model);
    });

    const maxPort = settings.startPort + success.length - 1;
    if (maxPort > 65535) {
      throw new Error(`端口范围溢出，当前成功节点数会使用到 ${maxPort}`);
    }

    const { config, nodes } = generateSingboxConfig({ nodes: success, socksSettings: settings });
    latestConfigText = JSON.stringify(config, null, 2);

    el.cfg.textContent = latestConfigText;
    el.guide.textContent = buildDeployGuide();
    renderSummary(lines.length, success.length, failures.length);
    renderSuccessRows(nodes);
    renderFailures(failures);

    el.dlCfg.disabled = !success.length;
    el.cpCfg.disabled = !success.length;
  } catch (err) {
    renderSummary(0, 0, 1);
    renderFailures([{ line: 0, reason: String(err.message || err), raw: "" }]);
    el.cfg.textContent = "";
    el.dlCfg.disabled = true;
    el.cpCfg.disabled = true;
  }
}

function downloadConfig() {
  const blob = new Blob([latestConfigText], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "config.json";
  a.click();
  URL.revokeObjectURL(url);
}

async function copyText(text) {
  await navigator.clipboard.writeText(text);
}

el.generate.addEventListener("click", handleGenerate);
el.dlCfg.addEventListener("click", downloadConfig);
el.cpCfg.addEventListener("click", () => copyText(latestConfigText));
el.cpGuide.addEventListener("click", () => copyText(el.guide.textContent));

el.guide.textContent = buildDeployGuide();
