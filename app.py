from __future__ import annotations

import base64
import csv
import importlib
import io
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, quote, quote_plus, unquote, urlparse
from urllib.request import urlopen

import streamlit as st

TARGET_SINGBOX_VERSION = "1.10.x"
SUPPORTED_PROTOCOLS = {"vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "anytls"}
GOOGLE_TRANSLATE_GTX_API = "https://translate.googleapis.com/translate_a/single"
LOCAL_TRANSLATION_HINTS = {
    "法国家宽": "france home broadband",
    "法国家庭宽带": "france home broadband",
    "法国家庭": "france home",
    "法国": "france",
    "日本": "japan",
    "新加坡": "singapore",
    "香港": "hong-kong",
    "台湾": "taiwan",
    "美国": "united states",
    "英国": "united kingdom",
    "家宽": "home broadband",
}
EXTERNAL_PARSER_ADAPTERS: tuple[tuple[str, str], ...] = (
    # 推荐把成熟解析库适配到 parse_share_link(str) -> dict
    ("share_link_parser", "parse_share_link"),
    ("xray_uri_parser", "parse"),
    ("subconverter_parser", "parse"),
)


class ParseError(Exception):
    def __init__(self, category: str, message: str):
        super().__init__(message)
        self.category = category
        self.message = message


@dataclass
class NodeModel:
    id: str
    display_name: str
    protocol_type: str
    server: str
    server_port: int
    auth: dict[str, Any] = field(default_factory=dict)
    transport: dict[str, Any] = field(default_factory=dict)
    tls: dict[str, Any] = field(default_factory=dict)
    reality: dict[str, Any] = field(default_factory=dict)
    flow: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    raw_input: str = ""


def parse_lines(text: str) -> list[str]:
    cleaned = []
    for raw in text.splitlines():
        line = raw.strip().strip("\"'").strip()
        if line:
            cleaned.append(line)
    return cleaned


def clean_display_name(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    text = re.sub(r"^[\[\(（【][^\]\)）】]{1,12}[\]\)）】]\s*", "", text)
    return text.strip()


def local_glossary_translate(text: str) -> str:
    out = str(text or "")
    for k in sorted(LOCAL_TRANSLATION_HINTS.keys(), key=len, reverse=True):
        out = out.replace(k, f" {LOCAL_TRANSLATION_HINTS[k]} ")
    return re.sub(r"\s+", " ", out).strip()


def safe_unquote(value: str) -> str:
    try:
        return unquote(value)
    except Exception:
        return value


def decode_base64_flexible(raw: str) -> str:
    normalized = raw.replace("-", "+").replace("_", "/")
    normalized += "=" * ((4 - len(normalized) % 4) % 4)
    try:
        return base64.b64decode(normalized).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def sanitize_tag_part(value: str) -> str:
    out = re.sub(r"[^a-zA-Z0-9_-]+", "-", (value or "node").strip())
    out = out.strip("-")
    return (out or "node")[:36]


def romanize_text(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""

    try:
        pypinyin = importlib.import_module("pypinyin")
        parts = pypinyin.lazy_pinyin(text)
        return "-".join([x for x in parts if x]).strip("-")
    except Exception:
        pass

    try:
        unidecode = importlib.import_module("unidecode")
        translit = str(unidecode.unidecode(text))
        return translit.strip()
    except Exception:
        pass

    normalized = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    if normalized.strip():
        return normalized.strip()
    codepoints = []
    for ch in text:
        if "\u4e00" <= ch <= "\u9fff":
            codepoints.append(f"u{ord(ch):x}")
        elif ch.isalnum():
            codepoints.append(ch.lower())
    return "-".join(codepoints)


def translate_text_to_english_online(text: str, timeout_seconds: int = 5) -> str:
    raw = str(text or "").strip()
    if not raw:
        return ""
    query = (
        f"{GOOGLE_TRANSLATE_GTX_API}"
        f"?client=gtx&sl=auto&tl=en&dt=t&q={quote_plus(raw)}"
    )
    req = urlopen(query, timeout=timeout_seconds)
    body = req.read().decode("utf-8", errors="ignore")
    payload = json.loads(body)
    if not isinstance(payload, list) or not payload or not isinstance(payload[0], list):
        return ""
    chunks = []
    for part in payload[0]:
        if isinstance(part, list) and part and isinstance(part[0], str):
            chunks.append(part[0])
    return " ".join(chunks).strip()


def parse_query(query: str) -> dict[str, str]:
    parsed = parse_qs(query, keep_blank_values=True)
    return {k: v[0] if v else "" for k, v in parsed.items()}


def parse_common(line: str, idx: int) -> tuple[NodeModel, Any, dict[str, str]]:
    try:
        u = urlparse(line)
        port = int(u.port or 0)
    except Exception:
        raise variant_error("链接结构异常，无法解析 host/port")
    q = parse_query(u.query)
    model = NodeModel(
        id=f"node-{idx+1}",
        display_name=clean_display_name(safe_unquote(u.fragment) if u.fragment else ""),
        protocol_type=u.scheme,
        server=u.hostname or "",
        server_port=port,
        extra={"query": q},
        raw_input=line,
    )
    if not model.display_name:
        model.display_name = clean_display_name(safe_unquote(q.get("remarks") or q.get("remark") or q.get("ps") or ""))
    return model, u, q


def missing_field_error(message: str) -> ParseError:
    return ParseError("节点缺字段", message)


def variant_error(message: str) -> ParseError:
    return ParseError("未识别变体格式", message)


def parse_tls_and_transport(model: NodeModel, q: dict[str, str]) -> None:
    model.transport = {
        "type": q.get("type") or q.get("network") or "tcp",
        "path": safe_unquote(q.get("path", "")),
        "host": q.get("host") or q.get("sni") or "",
        "service_name": q.get("serviceName") or q.get("service_name") or "",
        "packet_encoding": q.get("packetEncoding") or q.get("packet_encoding") or "",
    }

    has_reality_markers = bool(q.get("pbk") or q.get("publicKey") or q.get("public_key"))
    tls_enabled = q.get("security") in {"tls", "reality"} or q.get("tls") == "1" or has_reality_markers
    model.tls = {
        "enabled": tls_enabled,
        "server_name": q.get("sni") or q.get("serverName") or q.get("peer") or "",
        "alpn": [x.strip() for x in q.get("alpn", "").split(",") if x.strip()],
        "insecure": q.get("allowInsecure") == "1" or q.get("insecure") == "1",
        "fingerprint": q.get("fp") or q.get("fingerprint") or "",
    }

    if q.get("security") == "reality" or has_reality_markers:
        model.reality = {
            "enabled": True,
            "public_key": q.get("pbk") or q.get("publicKey") or q.get("public_key") or "",
            "short_id": q.get("sid") or q.get("shortId") or q.get("short_id") or "",
        }

    flow = q.get("flow", "")
    if not flow and q.get("xtls") == "2":
        flow = "xtls-rprx-vision"
    model.flow = flow


def parse_vless_base64_authority_variant(line: str, idx: int) -> NodeModel:
    model, _u, q = parse_common(line, idx)
    encoded_authority = line[len("vless://") :].split("?", 1)[0].split("#", 1)[0].strip()
    decoded = decode_base64_flexible(encoded_authority)
    if not decoded:
        raise variant_error("VLESS 变体 authority 不是可解码 Base64")

    # 常见变体: none:uuid@host:port
    left, sep, right = decoded.partition("@")
    if not sep:
        raise variant_error("VLESS Base64 authority 缺少 @ 分隔")
    user = left.split(":", 1)[1] if ":" in left else left
    host, sep2, port_text = right.rpartition(":")
    if not sep2:
        raise variant_error("VLESS Base64 authority 缺少端口")

    try:
        port = int(port_text)
    except Exception:
        raise variant_error("VLESS Base64 authority 端口非法")

    model.server = host.strip()
    model.server_port = port
    model.auth = {"uuid": user.strip()}
    parse_tls_and_transport(model, q)
    if not model.auth["uuid"]:
        raise missing_field_error("缺少 UUID")
    return model


def parse_vless(line: str, idx: int) -> NodeModel:
    model, u, q = parse_common(line, idx)
    model.auth = {"uuid": u.username or q.get("id", "")}
    parse_tls_and_transport(model, q)

    if not model.auth["uuid"]:
        # 兜底: vless://<base64(authority)>?...
        return parse_vless_base64_authority_variant(line, idx)

    if not model.auth["uuid"]:
        raise missing_field_error("缺少 UUID")
    if model.reality.get("enabled") and not model.reality.get("public_key"):
        raise missing_field_error("REALITY 缺少 public_key")
    if "vision" in line.lower() and not model.flow:
        raise missing_field_error("Vision 缺少 flow")
    return model


def parse_vmess_base64_json(line: str, idx: int) -> NodeModel:
    raw_body = line[len("vmess://") :]
    payload_raw = decode_base64_flexible(raw_body)
    if not payload_raw:
        if raw_body.startswith("{") and raw_body.endswith("}"):
            payload_raw = raw_body
        else:
            decoded_uri_json = safe_unquote(raw_body)
            if decoded_uri_json.startswith("{") and decoded_uri_json.endswith("}"):
                payload_raw = decoded_uri_json
    if not payload_raw:
        raise variant_error("VMess 变体无法按 Base64/JSON 解析")
    try:
        payload = json.loads(payload_raw)
    except Exception:
        raise variant_error("VMess JSON 解析失败")

    model = NodeModel(
        id=f"node-{idx+1}",
        display_name=payload.get("ps", ""),
        protocol_type="vmess",
        server=payload.get("add", ""),
        server_port=int(payload.get("port", 0)),
        auth={
            "uuid": payload.get("id", ""),
            "alter_id": int(payload.get("aid", 0)),
            "security": payload.get("scy") or payload.get("type") or "auto",
        },
        raw_input=line,
    )

    q_like = {
        "type": payload.get("net", "tcp"),
        "path": payload.get("path", ""),
        "host": payload.get("host", ""),
        "security": "tls" if payload.get("tls") == "tls" else "",
        "sni": payload.get("sni", ""),
        "alpn": payload.get("alpn", ""),
        "fp": payload.get("fp", ""),
        "serviceName": payload.get("serviceName", ""),
    }
    model.extra = {"query": q_like}
    parse_tls_and_transport(model, q_like)

    if not model.auth["uuid"]:
        raise missing_field_error("VMess 缺少 UUID")
    return model


def parse_vmess_uri_variant(line: str, idx: int) -> NodeModel:
    model, u, q = parse_common(line, idx)
    model.protocol_type = "vmess"
    model.auth = {
        "uuid": u.username or "",
        "alter_id": int(q.get("aid", "0") or 0),
        "security": q.get("scy") or q.get("encryption") or "auto",
    }
    parse_tls_and_transport(model, q)
    if not model.auth["uuid"]:
        raise missing_field_error("VMess 缺少 UUID")
    return model


def parse_vmess(line: str, idx: int) -> NodeModel:
    errors: list[str] = []
    for parser in (parse_vmess_base64_json, parse_vmess_uri_variant):
        try:
            return parser(line, idx)
        except ParseError as exc:
            errors.append(exc.message)
    raise variant_error(f"VMess 变体解析失败: {'; '.join(errors)}")


def parse_trojan(line: str, idx: int) -> NodeModel:
    model, u, q = parse_common(line, idx)
    model.auth = {"password": u.username or q.get("password", "")}
    parse_tls_and_transport(model, q)
    if not model.auth["password"]:
        raise missing_field_error("缺少 Trojan 密码")
    return model


def parse_ss(line: str, idx: int) -> NodeModel:
    model, u, _q = parse_common(line, idx)

    method = u.username or ""
    password = u.password or ""
    if method and not password:
        decoded = decode_base64_flexible(method)
        if ":" in decoded:
            method, password = decoded.split(":", 1)

    model.auth = {"method": method, "password": password}
    model.transport = {"type": "tcp"}

    if not method or not password:
        raise missing_field_error("Shadowsocks 缺少 method 或 password")
    return model


def parse_hysteria2(line: str, idx: int) -> NodeModel:
    model, u, q = parse_common(line, idx)
    model.protocol_type = "hysteria2"
    model.auth = {"password": u.username or q.get("auth", "") or q.get("password", "")}
    parse_tls_and_transport(model, q)
    model.extra["obfs"] = q.get("obfs", "")
    model.extra["obfs_password"] = q.get("obfs-password") or q.get("obfs_password") or ""
    if not model.auth["password"]:
        raise missing_field_error("Hysteria2 缺少认证密码")
    return model


def parse_tuic(line: str, idx: int) -> NodeModel:
    model, u, q = parse_common(line, idx)
    model.auth = {"uuid": u.username or q.get("uuid", ""), "password": u.password or q.get("password", "") or q.get("token", "")}
    model.tls = {
        "enabled": True,
        "server_name": q.get("sni", ""),
        "alpn": [x.strip() for x in q.get("alpn", "").split(",") if x.strip()],
        "insecure": q.get("allow_insecure") == "1" or q.get("insecure") == "1",
    }
    if not model.auth["uuid"] or not model.auth["password"]:
        raise missing_field_error("TUIC 缺少 uuid 或 password")
    return model


def parse_anytls(line: str, idx: int) -> NodeModel:
    model, u, q = parse_common(line, idx)
    model.auth = {"password": u.username or ""}
    model.tls = {"enabled": True, "server_name": q.get("sni", ""), "insecure": q.get("insecure") == "1"}
    if not model.auth["password"]:
        raise missing_field_error("AnyTLS 缺少密码")
    return model


def _normalize_protocol_name(name: str) -> str:
    value = (name or "").lower().strip()
    if value == "hy2":
        return "hysteria2"
    return value


def _build_model_from_external_dict(data: dict[str, Any], line: str, idx: int, fallback_scheme: str, parser_name: str) -> NodeModel:
    protocol = _normalize_protocol_name(str(data.get("protocol") or data.get("type") or fallback_scheme))
    server = str(data.get("server") or data.get("address") or data.get("host") or "").strip()
    try:
        server_port = int(data.get("server_port") or data.get("port") or 0)
    except Exception:
        server_port = 0

    model = NodeModel(
        id=f"node-{idx+1}",
        display_name=str(data.get("display_name") or data.get("remark") or data.get("name") or data.get("ps") or ""),
        protocol_type=protocol,
        server=server,
        server_port=server_port,
        raw_input=line,
        extra={"parser_source": f"external:{parser_name}", "raw_external": data},
    )

    auth = data.get("auth") if isinstance(data.get("auth"), dict) else {}
    model.auth = {
        "uuid": auth.get("uuid") or data.get("uuid") or data.get("id") or "",
        "password": auth.get("password") or data.get("password") or data.get("token") or "",
        "method": auth.get("method") or data.get("method") or "",
        "alter_id": auth.get("alter_id") or data.get("alter_id") or data.get("aid") or 0,
        "security": auth.get("security") or data.get("security") or data.get("encryption") or "auto",
    }

    transport = data.get("transport") if isinstance(data.get("transport"), dict) else {}
    model.transport = {
        "type": transport.get("type") or data.get("network") or "tcp",
        "path": transport.get("path") or data.get("path") or "",
        "host": transport.get("host") or data.get("host_header") or "",
        "service_name": transport.get("service_name") or data.get("serviceName") or "",
        "packet_encoding": transport.get("packet_encoding") or data.get("packetEncoding") or "",
    }

    tls_data = data.get("tls")
    if isinstance(tls_data, dict):
        tls_enabled = bool(tls_data.get("enabled", False))
        server_name = tls_data.get("server_name") or tls_data.get("sni") or ""
        alpn = tls_data.get("alpn") or []
        insecure = bool(tls_data.get("insecure", False))
        fingerprint = tls_data.get("fingerprint") or ""
    else:
        tls_enabled = bool(tls_data)
        server_name = str(data.get("sni") or data.get("server_name") or "")
        alpn = data.get("alpn") or []
        insecure = bool(data.get("insecure", False))
        fingerprint = str(data.get("fp") or data.get("fingerprint") or "")
    model.tls = {
        "enabled": tls_enabled,
        "server_name": server_name,
        "alpn": alpn if isinstance(alpn, list) else [str(alpn)] if alpn else [],
        "insecure": insecure,
        "fingerprint": fingerprint,
    }

    reality_data = data.get("reality")
    if isinstance(reality_data, dict):
        model.reality = {
            "enabled": bool(reality_data.get("enabled", False)),
            "public_key": reality_data.get("public_key") or reality_data.get("pbk") or "",
            "short_id": reality_data.get("short_id") or reality_data.get("sid") or "",
        }
    else:
        pbk = data.get("pbk") or data.get("public_key") or ""
        sid = data.get("sid") or data.get("short_id") or ""
        if pbk or sid:
            model.reality = {"enabled": True, "public_key": pbk, "short_id": sid}

    model.flow = str(data.get("flow") or "")
    return model


def parse_line_with_external_adapters(line: str, idx: int, scheme: str) -> NodeModel | None:
    for module_name, func_name in EXTERNAL_PARSER_ADAPTERS:
        try:
            module = importlib.import_module(module_name)
        except Exception:
            continue

        parser_func = getattr(module, func_name, None)
        if not callable(parser_func):
            continue

        try:
            parsed = parser_func(line)
        except Exception as exc:
            raise variant_error(f"外部解析器 {module_name}.{func_name} 执行失败: {exc}")

        if not parsed:
            continue
        if not isinstance(parsed, dict):
            raise variant_error(f"外部解析器 {module_name}.{func_name} 返回格式不是 dict")

        model = _build_model_from_external_dict(parsed, line, idx, scheme, f"{module_name}.{func_name}")
        if not model.server:
            raise missing_field_error("外部解析结果缺少服务器地址")
        if not (1 <= int(model.server_port) <= 65535):
            raise missing_field_error("外部解析结果端口无效或缺失")
        if model.protocol_type not in SUPPORTED_PROTOCOLS:
            raise variant_error(f"外部解析结果协议不在支持范围: {model.protocol_type}")
        return model
    return None


def parse_line(line: str, idx: int) -> NodeModel:
    scheme = line.split("://", 1)[0].lower() if "://" in line else ""
    if scheme not in SUPPORTED_PROTOCOLS:
        raise ParseError("未识别变体格式", f"协议不支持或无法识别: {scheme or '(空)'}")

    external_error: ParseError | None = None
    try:
        external_model = parse_line_with_external_adapters(line, idx, scheme)
        if external_model is not None:
            if not external_model.display_name:
                external_model.display_name = f"{external_model.protocol_type.upper()}-{idx+1}"
            return external_model
    except ParseError as exc:
        external_error = exc

    parser_map = {
        "vless": parse_vless,
        "vmess": parse_vmess,
        "trojan": parse_trojan,
        "ss": parse_ss,
        "hysteria2": parse_hysteria2,
        "hy2": parse_hysteria2,
        "tuic": parse_tuic,
        "anytls": parse_anytls,
    }
    parser = parser_map.get(scheme)
    if not parser:
        raise ParseError("未识别变体格式", f"协议已识别但未实现解析器: {scheme}")

    try:
        model = parser(line, idx)
    except ParseError as local_exc:
        if external_error:
            if local_exc.category == "节点缺字段":
                raise local_exc
            raise ParseError("未识别变体格式", f"外部解析失败: {external_error.message}；本地解析失败: {local_exc.message}")
        raise

    if model.protocol_type == "hy2":
        model.protocol_type = "hysteria2"
    if not model.server:
        raise missing_field_error("缺少服务器地址")
    if not (1 <= int(model.server_port) <= 65535):
        raise missing_field_error("端口无效或缺失")
    if not model.display_name:
        model.display_name = f"{model.protocol_type.upper()}-{idx+1}"
    model.extra.setdefault("parser_source", "local")
    return model


def compact(value: Any) -> Any:
    if isinstance(value, list):
        return [compact(v) for v in value if compact(v) is not None]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            vv = compact(v)
            if vv in (None, "", [], {}):
                continue
            out[k] = vv
        return out
    return value


def _json_clone(value: Any) -> Any:
    return json.loads(json.dumps(value))


def _collect_existing_ports(config: dict[str, Any]) -> set[int]:
    ports: set[int] = set()
    for inbound in config.get("inbounds", []) if isinstance(config.get("inbounds"), list) else []:
        try:
            p = int(inbound.get("listen_port"))
            if 1 <= p <= 65535:
                ports.add(p)
        except Exception:
            continue
    return ports


def _collect_existing_tags(config: dict[str, Any]) -> set[str]:
    tags: set[str] = set()
    for inbound in config.get("inbounds", []) if isinstance(config.get("inbounds"), list) else []:
        tag = inbound.get("tag")
        if isinstance(tag, str) and tag:
            tags.add(tag)
    for outbound in config.get("outbounds", []) if isinstance(config.get("outbounds"), list) else []:
        tag = outbound.get("tag")
        if isinstance(tag, str) and tag:
            tags.add(tag)
    return tags


def _unique_tag(base: str, used_tags: set[str]) -> str:
    if base not in used_tags:
        used_tags.add(base)
        return base
    i = 2
    while True:
        candidate = f"{base}-{i}"
        if candidate not in used_tags:
            used_tags.add(candidate)
            return candidate
        i += 1


def analyze_base_config_conflicts(config: dict[str, Any]) -> list[str]:
    conflicts: list[str] = []
    inbound_tags_seen: set[str] = set()
    outbound_tags_seen: set[str] = set()
    inbound_endpoints_seen: set[tuple[str, int]] = set()
    outbound_tags: set[str] = set()

    inbounds = config.get("inbounds", []) if isinstance(config.get("inbounds"), list) else []
    outbounds = config.get("outbounds", []) if isinstance(config.get("outbounds"), list) else []
    route = config.get("route", {}) if isinstance(config.get("route"), dict) else {}
    rules = route.get("rules", []) if isinstance(route.get("rules"), list) else []

    for i, inbound in enumerate(inbounds, start=1):
        tag = inbound.get("tag")
        if isinstance(tag, str) and tag:
            if tag in inbound_tags_seen:
                conflicts.append(f"inbounds 第 {i} 条 tag 冲突: {tag}")
            inbound_tags_seen.add(tag)

        listen = str(inbound.get("listen") or "0.0.0.0")
        try:
            port = int(inbound.get("listen_port"))
        except Exception:
            port = 0
        if 1 <= port <= 65535:
            endpoint = (listen, port)
            if endpoint in inbound_endpoints_seen:
                conflicts.append(f"inbound 监听冲突: {listen}:{port}")
            inbound_endpoints_seen.add(endpoint)

    for i, outbound in enumerate(outbounds, start=1):
        tag = outbound.get("tag")
        if isinstance(tag, str) and tag:
            if tag in outbound_tags_seen:
                conflicts.append(f"outbounds 第 {i} 条 tag 冲突: {tag}")
            outbound_tags_seen.add(tag)
            outbound_tags.add(tag)

    for i, rule in enumerate(rules, start=1):
        outbound = rule.get("outbound")
        if isinstance(outbound, str) and outbound and outbound not in outbound_tags:
            conflicts.append(f"route.rules 第 {i} 条引用了不存在的 outbound: {outbound}")

    return conflicts


def extract_existing_local_rows(config: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for inbound in config.get("inbounds", []) if isinstance(config.get("inbounds"), list) else []:
        if inbound.get("type") not in {"socks", "shadowsocks"}:
            continue
        users = inbound.get("users", []) if isinstance(inbound.get("users"), list) else []
        user0 = users[0] if users and isinstance(users[0], dict) else {}
        rows.append(
            {
                "类型": "原配置",
                "本地协议": inbound.get("type", ""),
                "inbound_tag": inbound.get("tag", ""),
                "监听": f"{inbound.get('listen', '0.0.0.0')}:{inbound.get('listen_port', '')}",
                "用户名": user0.get("username", ""),
                "密码": user0.get("password", inbound.get("password", "")),
                "UDP": "是" if inbound.get("udp") else "否",
            }
        )
    return rows


def build_local_ss_uri(method: str, password: str, listen: str, port: int, remark: str) -> str:
    raw = f"{method}:{password}@{listen}:{port}".encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")
    return f"ss://{encoded}#{quote(remark or 'local-ss')}"


def build_tag_from_node_remark(display_name: str, use_online_translation: bool = True) -> str:
    source = local_glossary_translate(clean_display_name(display_name))
    if use_online_translation and source:
        try:
            translated = translate_text_to_english_online(source)
            if translated:
                source = translated
        except Exception:
            pass
    source = source or local_glossary_translate(display_name) or display_name or "node"
    return sanitize_tag_part(romanize_text(source) or source)


def normalize_imported_tags_to_english(
    config: dict[str, Any],
    use_online_translation: bool = False,
    translator: Any | None = None,
) -> tuple[dict[str, Any], int]:
    cloned = _json_clone(config)
    rename_map: dict[str, str] = {}
    used_tags = _collect_existing_tags(cloned)
    changed = 0
    translation_cache: dict[str, str] = {}
    translate_func = translator or translate_text_to_english_online

    def _convert_tag(tag: str, remark_source: str) -> str:
        source = local_glossary_translate(clean_display_name(remark_source)) or tag
        if use_online_translation:
            if source not in translation_cache:
                try:
                    translation_cache[source] = translate_func(source)
                except Exception:
                    translation_cache[source] = ""
            translated = translation_cache[source]
            if translated:
                source = translated

        romanized = romanize_text(source)
        base = sanitize_tag_part(romanized or source or tag)
        if base == tag:
            return tag
        candidate = base
        if candidate in used_tags and candidate != tag:
            i = 2
            while f"{base}-{i}" in used_tags:
                i += 1
            candidate = f"{base}-{i}"
        return candidate

    for section in ("inbounds", "outbounds"):
        items = cloned.get(section, []) if isinstance(cloned.get(section), list) else []
        for item in items:
            old = item.get("tag")
            if not isinstance(old, str) or not old:
                continue
            remark_source = (
                item.get("remark")
                or item.get("remarks")
                or item.get("name")
                or item.get("display_name")
                or item.get("ps")
                or old
            )
            new = _convert_tag(old, str(remark_source))
            if new != old:
                item["tag"] = new
                rename_map[old] = new
                used_tags.discard(old)
                used_tags.add(new)
                changed += 1

    route = cloned.get("route", {}) if isinstance(cloned.get("route"), dict) else {}
    rules = route.get("rules", []) if isinstance(route.get("rules"), list) else []
    for rule in rules:
        inbound = rule.get("inbound")
        if isinstance(inbound, list):
            rule["inbound"] = [rename_map.get(x, x) for x in inbound]
        outbound = rule.get("outbound")
        if isinstance(outbound, str):
            rule["outbound"] = rename_map.get(outbound, outbound)

    return cloned, changed


def build_transport(model: NodeModel) -> dict[str, Any]:
    t = model.transport or {}
    out = {"type": t.get("type", "tcp")}
    if t.get("path"):
        out["path"] = t["path"]
    if t.get("host"):
        out["headers"] = {"Host": t["host"]}
    if t.get("service_name"):
        out["service_name"] = t["service_name"]
    return out


def build_tls(model: NodeModel) -> dict[str, Any] | None:
    if not model.tls.get("enabled") and not model.reality.get("enabled"):
        return None

    out = {
        "enabled": True,
        "server_name": model.tls.get("server_name"),
        "insecure": model.tls.get("insecure"),
        "alpn": model.tls.get("alpn"),
        "utls": {"enabled": True, "fingerprint": model.tls.get("fingerprint")}
        if model.tls.get("fingerprint")
        else None,
    }
    if model.reality.get("enabled"):
        out["reality"] = {
            "enabled": True,
            "public_key": model.reality.get("public_key"),
            "short_id": model.reality.get("short_id", ""),
        }
    return compact(out)


def build_outbound(model: NodeModel, tag: str) -> dict[str, Any]:
    common = {
        "tag": tag,
        "type": model.protocol_type,
        "server": model.server,
        "server_port": model.server_port,
    }

    if model.protocol_type == "vless":
        return compact(
            {
                **common,
                "uuid": model.auth.get("uuid"),
                "flow": model.flow,
                "tls": build_tls(model),
                "transport": build_transport(model),
            }
        )
    if model.protocol_type == "vmess":
        return compact(
            {
                **common,
                "uuid": model.auth.get("uuid"),
                "alter_id": model.auth.get("alter_id", 0),
                "security": model.auth.get("security", "auto"),
                "tls": build_tls(model),
                "transport": build_transport(model),
            }
        )
    if model.protocol_type == "trojan":
        return compact({**common, "password": model.auth.get("password"), "tls": build_tls(model), "transport": build_transport(model)})
    if model.protocol_type == "ss":
        return compact({**common, "method": model.auth.get("method"), "password": model.auth.get("password")})
    if model.protocol_type == "hysteria2":
        return compact(
            {
                **common,
                "password": model.auth.get("password"),
                "tls": build_tls(model),
                "obfs": {
                    "type": model.extra.get("obfs"),
                    "password": model.extra.get("obfs_password", ""),
                }
                if model.extra.get("obfs")
                else None,
            }
        )
    if model.protocol_type == "tuic":
        return compact({**common, "uuid": model.auth.get("uuid"), "password": model.auth.get("password"), "tls": build_tls(model)})
    if model.protocol_type == "anytls":
        return compact({**common, "password": model.auth.get("password"), "tls": build_tls(model)})
    return common


def generate_config(
    nodes: list[NodeModel],
    listen: str,
    start_port: int,
    username: str,
    password: str,
    udp: bool,
    local_output_type: str = "shadowsocks",
    local_ss_method: str = "aes-256-gcm",
    use_online_tag_translation: bool = False,
    base_config: dict[str, Any] | None = None,
    append_to_base: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    inbounds = []
    outbounds = []
    rules = []
    mapping_rows = []
    used_ports = _collect_existing_ports(base_config or {}) if append_to_base and base_config else set()
    used_tags = _collect_existing_tags(base_config or {}) if append_to_base and base_config else set()

    if not append_to_base:
        outbounds.extend([{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}])
        used_tags.update({"direct", "block"})
    else:
        # 基于导入配置时，如果缺省 direct/block，补齐常用基础出站
        if "direct" not in used_tags:
            outbounds.append({"type": "direct", "tag": "direct"})
            used_tags.add("direct")
        if "block" not in used_tags:
            outbounds.append({"type": "block", "tag": "block"})
            used_tags.add("block")

    for i, node in enumerate(nodes):
        port = start_port + i
        while port in used_ports:
            port += 1
        if port > 65535:
            raise ValueError("可用端口不足：导入配置已占用过多端口，请调整起始端口")
        used_ports.add(port)

        readable = build_tag_from_node_remark(node.display_name, use_online_translation=use_online_tag_translation) or sanitize_tag_part(node.display_name or f"{node.protocol_type}-{i+1}")
        inbound_prefix = "socks-in" if local_output_type == "socks" else "ss-in"
        inbound_tag = _unique_tag(f"{inbound_prefix}-{i+1}-{readable}", used_tags)
        outbound_tag = _unique_tag(f"proxy-out-{i+1}-{readable}", used_tags)

        if local_output_type == "shadowsocks":
            local_share_link = build_local_ss_uri(local_ss_method, password, listen, port, node.display_name)
            inbound_obj = {
                "type": "shadowsocks",
                "tag": inbound_tag,
                "listen": listen,
                "listen_port": port,
                "method": local_ss_method,
                "password": password,
                "network": "tcp,udp" if udp else "tcp",
            }
        else:
            local_share_link = ""
            inbound_obj = {
                "type": "socks",
                "tag": inbound_tag,
                "listen": listen,
                "listen_port": port,
                "users": [{"username": username, "password": password}],
                "udp": udp,
            }
        inbounds.append(inbound_obj)
        outbounds.append(build_outbound(node, outbound_tag))
        rules.append({"inbound": [inbound_tag], "outbound": outbound_tag})

        mapping_rows.append(
            {
                "节点备注": node.display_name,
                "协议": node.protocol_type,
                "解析来源": node.extra.get("parser_source", "local"),
                "inbound_tag": inbound_tag,
                "outbound_tag": outbound_tag,
                "远端地址": f"{node.server}:{node.server_port}",
                "本地协议": "shadowsocks" if local_output_type == "shadowsocks" else "socks5",
                "本地监听": f"{listen}:{port}",
                "用户名": username,
                "密码": password,
                "UDP": "是" if udp else "否",
                "本地分享链接": local_share_link,
            }
        )

    config = compact(
        _json_clone(base_config)
        if append_to_base and isinstance(base_config, dict)
        else {
            "log": {"level": "info", "timestamp": True},
            "dns": {
                "servers": [{"tag": "google", "address": "https://dns.google/dns-query"}],
                "final": "google",
            },
            "inbounds": [],
            "outbounds": [],
            "route": {
                "auto_detect_interface": True,
                "final": "direct",
                "rules": [],
            },
        }
    )

    if not isinstance(config.get("inbounds"), list):
        config["inbounds"] = []
    if not isinstance(config.get("outbounds"), list):
        config["outbounds"] = []
    if not isinstance(config.get("route"), dict):
        config["route"] = {}
    if not isinstance(config["route"].get("rules"), list):
        config["route"]["rules"] = []

    config["inbounds"].extend(inbounds)
    config["outbounds"].extend(outbounds)
    config["route"]["rules"].extend(rules)
    config["route"].setdefault("final", "direct")
    return config, mapping_rows


def build_guide() -> str:
    return "\n".join(
        [
            "# sing-box 部署说明",
            "",
            "1. 将生成的 config.json 放到服务器目录（例如 /etc/sing-box/config.json）",
            "2. 检查配置: sing-box check -c /etc/sing-box/config.json",
            "3. 启动运行: sing-box run -c /etc/sing-box/config.json",
            "",
            "# 后台运行",
            "- systemd: 创建 sing-box.service 后执行 systemctl enable --now sing-box",
            "- nohup: nohup sing-box run -c /etc/sing-box/config.json >/var/log/sing-box.log 2>&1 &",
            "",
            "# 防火墙与安全",
            "- 放行对应 SOCKS5 端口（TCP；UDP按需）",
            "- 若监听 0.0.0.0，请配置安全组和防火墙白名单",
            "- 避免弱密码，公网暴露建议强密码 + IP 限制",
        ]
    )


def mapping_to_csv(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def main() -> None:
    st.set_page_config(page_title="sing-box 本地代理配置生成器", layout="wide")
    st.title("代理转本地代理配置生成器")
    st.caption(f"目标 sing-box 版本: {TARGET_SINGBOX_VERSION} | 输出模式: 单文件汇总 config.json")

    st.subheader("A. 节点输入区")
    raw_text = st.text_area(
        "节点链接（每行一个，支持混合协议）",
        height=220,
        placeholder="vless://...\nvmess://...\ntrojan://...",
    )

    st.subheader("B. 本地输出设置区")
    c1, c2, c3 = st.columns(3)
    with c1:
        listen = st.text_input("监听地址", value="127.0.0.1")
        udp = st.checkbox("启用 UDP", value=True)
    with c2:
        start_port = st.number_input("起始端口（自动递增）", min_value=1, max_value=65535, value=31310)
    with c3:
        password = st.text_input("统一密码", value="change_me_please")
        username = st.text_input("统一用户名（仅 SOCKS5 使用）", value="user")

    local_output_type = st.radio("本地输出协议", ["shadowsocks", "socks5"], horizontal=True)
    ss_method = st.selectbox(
        "Shadowsocks method（仅 Shadowsocks 使用）",
        options=[
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "aes-128-gcm",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
        ],
        index=0,
    )

    st.info("启用 UDP 不代表上游所有协议和组合都稳定支持 UDP。Shadowsocks 模式会生成可带备注的本地 ss:// 分享链接。")

    st.subheader("C. 基于现有配置（可选）")
    generation_mode = st.radio("生成方式", ["新建配置（覆盖）", "在导入配置基础上追加"], horizontal=True)
    normalize_imported_tags = st.checkbox("导入时将节点备注转英文写入 tag（会同步更新 route 引用）", value=False)
    use_online_translation = st.checkbox("使用在线翻译 API（Google gtx，无需密钥，用于备注->英文tag）", value=True)
    uploaded_config_file = st.file_uploader("导入现有 config.json", type=["json"])
    imported_base_config: dict[str, Any] | None = None
    normalized_changed_count = 0
    if uploaded_config_file is not None:
        try:
            imported_base_config = json.loads(uploaded_config_file.getvalue().decode("utf-8"))
            if normalize_imported_tags:
                imported_base_config, normalized_changed_count = normalize_imported_tags_to_english(
                    imported_base_config,
                    use_online_translation=use_online_translation,
                )
            existing_in = len(imported_base_config.get("inbounds", [])) if isinstance(imported_base_config.get("inbounds"), list) else 0
            existing_out = len(imported_base_config.get("outbounds", [])) if isinstance(imported_base_config.get("outbounds"), list) else 0
            st.caption(f"已导入配置：inbounds={existing_in}, outbounds={existing_out}, tag 转写={normalized_changed_count}")
        except Exception as exc:
            st.error(f"导入配置解析失败：{exc}")
            imported_base_config = None

    if st.button("生成汇总配置", type="primary"):
        lines = parse_lines(raw_text)
        successes: list[NodeModel] = []
        failures: list[dict[str, Any]] = []
        base_local_rows: list[dict[str, Any]] = []

        append_mode = generation_mode == "在导入配置基础上追加"
        if append_mode and imported_base_config is None:
            st.error("你选择了“在导入配置基础上追加”，请先上传有效的 config.json")
            return
        if append_mode:
            base_conflicts = analyze_base_config_conflicts(imported_base_config or {})
            if base_conflicts:
                st.error("导入配置存在冲突，已阻止追加生成。请先修复原配置后再操作。")
                st.dataframe([{"冲突问题": x} for x in base_conflicts], use_container_width=True)
                return
            base_local_rows = extract_existing_local_rows(imported_base_config or {})

        for i, line in enumerate(lines):
            try:
                node = parse_line(line, i)
                successes.append(node)
            except ParseError as exc:
                failures.append(
                    {
                        "条目": i + 1,
                        "错误分类": exc.category,
                        "原始输入": line[:200],
                        "错误": exc.message,
                    }
                )
            except Exception as exc:
                failures.append(
                    {
                        "条目": i + 1,
                        "错误分类": "解析器异常",
                        "原始输入": line[:200],
                        "错误": str(exc),
                    }
                )

        try:
            config, mapping_rows = generate_config(
                successes,
                listen,
                int(start_port),
                username,
                password,
                udp,
                local_output_type="shadowsocks" if local_output_type == "shadowsocks" else "socks",
                local_ss_method=ss_method,
                use_online_tag_translation=use_online_translation,
                base_config=imported_base_config,
                append_to_base=append_mode,
            )
        except Exception as exc:
            st.error(f"生成失败：{exc}")
            return
        config_text = json.dumps(config, ensure_ascii=False, indent=2)
        guide = build_guide()

        st.subheader("D. 生成结果区")
        m1, m2, m3 = st.columns(3)
        m1.metric("总输入", len(lines))
        m2.metric("成功", len(successes))
        m3.metric("失败", len(failures))

        if append_mode:
            st.markdown("**原配置本地代理映射（导入）**")
            if base_local_rows:
                st.dataframe(base_local_rows, use_container_width=True)
            else:
                st.write("原配置中没有 socks/shadowsocks 入站。")

        st.markdown("**成功映射表**")
        st.dataframe(mapping_rows, use_container_width=True)

        st.markdown("**失败列表**")
        if failures:
            st.dataframe(failures, use_container_width=True)
        else:
            st.write("无失败项")

        st.markdown("**config.json**")
        st.code(config_text, language="json")

        st.markdown("**导出**")
        st.download_button("下载 config.json", data=config_text, file_name="config.json", mime="application/json")
        st.download_button("下载节点映射表 CSV", data=mapping_to_csv(mapping_rows), file_name="mapping.csv", mime="text/csv")

        st.subheader("E. 使用说明区")
        st.code(guide)
        st.download_button("下载部署说明 TXT", data=guide, file_name="deploy-guide.txt", mime="text/plain")


if __name__ == "__main__":
    main()
