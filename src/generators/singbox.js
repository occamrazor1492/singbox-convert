import { sanitizeTagPart } from "../core/model.js";

function buildBaseOutbound(model, tag) {
  const common = {
    tag,
    type: model.protocol_type,
    server: model.server,
    server_port: model.server_port
  };

  if (model.protocol_type === "vless") {
    return {
      ...common,
      uuid: model.auth.uuid,
      flow: model.flow || undefined,
      tls: buildTls(model),
      transport: buildTransport(model)
    };
  }

  if (model.protocol_type === "vmess") {
    return {
      ...common,
      uuid: model.auth.uuid,
      security: model.auth.security || "auto",
      alter_id: model.auth.alter_id || 0,
      tls: buildTls(model),
      transport: buildTransport(model)
    };
  }

  if (model.protocol_type === "trojan") {
    return {
      ...common,
      password: model.auth.password,
      tls: buildTls(model),
      transport: buildTransport(model)
    };
  }

  if (model.protocol_type === "ss") {
    return {
      ...common,
      method: model.auth.method,
      password: model.auth.password
    };
  }

  if (model.protocol_type === "hysteria2") {
    return {
      ...common,
      password: model.auth.password,
      tls: buildTls(model),
      obfs: model.extra.obfs
        ? {
            type: model.extra.obfs,
            password: model.extra.obfs_password || ""
          }
        : undefined
    };
  }

  if (model.protocol_type === "tuic") {
    return {
      ...common,
      uuid: model.auth.uuid,
      password: model.auth.password,
      tls: buildTls(model)
    };
  }

  if (model.protocol_type === "anytls") {
    return {
      ...common,
      password: model.auth.password,
      tls: buildTls(model)
    };
  }

  return common;
}

function buildTransport(model) {
  const t = model.transport || {};
  const out = {
    type: t.type || "tcp"
  };

  if (t.path) out.path = t.path;
  if (t.host) out.headers = { Host: t.host };
  if (t.service_name) out.service_name = t.service_name;

  return Object.keys(out).length > 1 ? out : { type: out.type };
}

function buildTls(model) {
  if (!model.tls?.enabled && !model.reality?.enabled) return undefined;

  const tls = {
    enabled: true,
    server_name: model.tls?.server_name || undefined,
    insecure: model.tls?.insecure || undefined,
    alpn: model.tls?.alpn?.length ? model.tls.alpn : undefined,
    utls: model.tls?.fingerprint
      ? { enabled: true, fingerprint: model.tls.fingerprint }
      : undefined
  };

  if (model.reality?.enabled) {
    tls.reality = {
      enabled: true,
      public_key: model.reality.public_key,
      short_id: model.reality.short_id || ""
    };
  }

  return tls;
}

function compact(obj) {
  if (Array.isArray(obj)) {
    return obj.map(compact).filter((x) => x !== undefined);
  }
  if (!obj || typeof obj !== "object") return obj;

  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    const vv = compact(v);
    if (vv === undefined) continue;
    if (typeof vv === "object" && !Array.isArray(vv) && Object.keys(vv).length === 0) continue;
    out[k] = vv;
  }
  return out;
}

export function generateSingboxConfig({ nodes, socksSettings }) {
  const inbounds = [];
  const outbounds = [
    { type: "direct", tag: "direct" },
    { type: "block", tag: "block" }
  ];
  const rules = [];

  nodes.forEach((node, i) => {
    const readable = sanitizeTagPart(node.display_name || `${node.protocol_type}-${i + 1}`);
    const inboundTag = `socks-in-${i + 1}-${readable}`;
    const outboundTag = `proxy-out-${i + 1}-${readable}`;
    const port = socksSettings.startPort + i;

    const inbound = {
      type: "socks",
      tag: inboundTag,
      listen: socksSettings.listen,
      listen_port: port,
      users: [{ username: socksSettings.username, password: socksSettings.password }],
      udp: !!socksSettings.udp
    };

    inbounds.push(inbound);
    outbounds.push(compact(buildBaseOutbound(node, outboundTag)));
    rules.push({ inbound: [inboundTag], outbound: outboundTag });

    node.__mapped = {
      inboundTag,
      outboundTag,
      listen: socksSettings.listen,
      port,
      username: socksSettings.username,
      password: socksSettings.password,
      udp: !!socksSettings.udp
    };
  });

  const config = compact({
    log: { level: "info", timestamp: true },
    dns: {
      servers: [{ tag: "google", address: "https://dns.google/dns-query" }],
      final: "google"
    },
    inbounds,
    outbounds,
    route: {
      auto_detect_interface: true,
      final: "direct",
      rules
    }
  });

  return { config, nodes };
}

export function buildDeployGuide() {
  return [
    "# sing-box 部署说明",
    "",
    "1. 将生成的 config.json 上传到服务器目录（例如 /etc/sing-box/config.json）",
    "2. 检查配置：sing-box check -c /etc/sing-box/config.json",
    "3. 启动运行：sing-box run -c /etc/sing-box/config.json",
    "",
    "# 后台运行",
    "- systemd: 建议创建 sing-box.service，并使用 systemctl enable --now sing-box",
    "- nohup: nohup sing-box run -c /etc/sing-box/config.json >/var/log/sing-box.log 2>&1 &",
    "",
    "# 防火墙与安全",
    "- 仅放行实际使用的 SOCKS5 端口（TCP；UDP按需）",
    "- 若监听 0.0.0.0，请同步配置安全组/防火墙白名单",
    "- 避免弱密码，公网暴露时建议强密码 + IP 限制"
  ].join("\n");
}
