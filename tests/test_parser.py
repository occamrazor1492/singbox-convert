import sys
import types
import unittest


# 让 app.py 在测试环境可导入（避免真实依赖 streamlit）
class _Ctx:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


st_stub = types.SimpleNamespace(
    set_page_config=lambda **k: None,
    title=lambda *a, **k: None,
    caption=lambda *a, **k: None,
    subheader=lambda *a, **k: None,
    text_area=lambda *a, **k: "",
    columns=lambda n: [_Ctx() for _ in range(n)],
    text_input=lambda *a, **k: "",
    checkbox=lambda *a, **k: False,
    number_input=lambda *a, **k: 1,
    info=lambda *a, **k: None,
    button=lambda *a, **k: False,
    error=lambda *a, **k: None,
    markdown=lambda *a, **k: None,
    dataframe=lambda *a, **k: None,
    write=lambda *a, **k: None,
    code=lambda *a, **k: None,
    download_button=lambda *a, **k: None,
    metric=lambda *a, **k: None,
)
sys.modules.setdefault("streamlit", st_stub)

import app  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_vless_base64_authority_variant(self):
        line = (
            "vless://bm9uZTo4ZjMyYTFhOC03ZDAyLTQ5NWMtYjcxNC0xMzU1M2Y3NjQ4MTFA"
            "ZnJob3N0LTEuMzg4ODk4Lnh5ejoyMDAwMQ?remarks=%E3%80%90%E4%B8%80%E3%80%91"
            "%E6%B3%95%E5%9B%BD%E5%AE%B6%E5%AE%BD&tls=1&peer=www.apple.com&tfo=1&xtls=2"
            "&pbk=XfV4TGu7vAGBo6q-u97tOXTD45IlOMk6lX1Axs8Z1ns&sid=c159bf"
        )
        node = app.parse_line(line, 0)
        self.assertEqual(node.protocol_type, "vless")
        self.assertEqual(node.server, "frhost-1.388898.xyz")
        self.assertEqual(node.server_port, 20001)
        self.assertEqual(node.auth.get("uuid"), "8f32a1a8-7d02-495c-b714-13553f764811")
        self.assertEqual(node.flow, "xtls-rprx-vision")

    def test_missing_field_category(self):
        with self.assertRaises(app.ParseError) as ctx:
            app.parse_line("trojan://@example.com:443?sni=example.com", 0)
        self.assertEqual(ctx.exception.category, "节点缺字段")

    def test_unrecognized_variant_category(self):
        with self.assertRaises(app.ParseError) as ctx:
            app.parse_line("vmess://not-base64-and-not-uri", 0)
        self.assertEqual(ctx.exception.category, "未识别变体格式")

    def test_external_parser_priority(self):
        class FakeMod:
            @staticmethod
            def parse_share_link(link: str):
                if not link.startswith("vless://"):
                    return None
                return {
                    "protocol": "vless",
                    "server": "ext.example.com",
                    "port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "remark": "from-external",
                    "tls": {"enabled": True, "sni": "ext.example.com"},
                }

        old = sys.modules.get("share_link_parser")
        sys.modules["share_link_parser"] = FakeMod
        try:
            node = app.parse_line("vless://broken-but-external-works", 0)
            self.assertEqual(node.server, "ext.example.com")
            self.assertEqual(node.extra.get("parser_source"), "external:share_link_parser.parse_share_link")
        finally:
            if old is None:
                del sys.modules["share_link_parser"]
            else:
                sys.modules["share_link_parser"] = old

    def test_generate_config_append_mode_avoids_port_and_tag_conflict(self):
        node = app.NodeModel(
            id="node-1",
            display_name="same-name",
            protocol_type="vless",
            server="new.example.com",
            server_port=443,
            auth={"uuid": "22222222-2222-2222-2222-222222222222"},
            tls={"enabled": True, "server_name": "new.example.com"},
            raw_input="vless://...",
            extra={"parser_source": "local"},
        )
        base = {
            "inbounds": [
                {"type": "socks", "tag": "socks-in-1-same-name", "listen_port": 31310},
            ],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "vless", "tag": "proxy-out-1-same-name", "server": "old", "server_port": 443, "uuid": "x"},
            ],
            "route": {"rules": [{"inbound": ["socks-in-1-same-name"], "outbound": "proxy-out-1-same-name"}]},
        }
        merged, rows = app.generate_config(
            [node],
            listen="127.0.0.1",
            start_port=31310,
            username="u",
            password="p",
            udp=True,
            local_output_type="socks",
            base_config=base,
            append_to_base=True,
        )

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["本地监听"], "127.0.0.1:31311")
        inbound_tags = [x.get("tag") for x in merged.get("inbounds", [])]
        outbound_tags = [x.get("tag") for x in merged.get("outbounds", [])]
        self.assertIn("socks-in-1-same-name-2", inbound_tags)
        self.assertIn("proxy-out-1-same-name-2", outbound_tags)

    def test_analyze_base_config_conflicts(self):
        bad = {
            "inbounds": [
                {"type": "socks", "tag": "dup-in", "listen": "127.0.0.1", "listen_port": 3000},
                {"type": "socks", "tag": "dup-in", "listen": "127.0.0.1", "listen_port": 3000},
            ],
            "outbounds": [
                {"type": "direct", "tag": "dup-out"},
                {"type": "block", "tag": "dup-out"},
            ],
            "route": {"rules": [{"outbound": "missing-tag"}]},
        }
        conflicts = app.analyze_base_config_conflicts(bad)
        self.assertTrue(any("inbounds" in x for x in conflicts))
        self.assertTrue(any("inbound 监听冲突" in x for x in conflicts))
        self.assertTrue(any("outbounds" in x for x in conflicts))
        self.assertTrue(any("不存在的 outbound" in x for x in conflicts))

    def test_generate_config_local_shadowsocks(self):
        node = app.NodeModel(
            id="node-1",
            display_name="JP-Node",
            protocol_type="trojan",
            server="up.example.com",
            server_port=443,
            auth={"password": "up"},
            tls={"enabled": True, "server_name": "up.example.com"},
            raw_input="trojan://...",
            extra={"parser_source": "local"},
        )
        config, rows = app.generate_config(
            [node],
            listen="127.0.0.1",
            start_port=31310,
            username="unused",
            password="localpass",
            udp=True,
            local_output_type="shadowsocks",
            local_ss_method="chacha20-ietf-poly1305",
        )
        self.assertEqual(config["inbounds"][0]["type"], "shadowsocks")
        self.assertTrue(rows[0]["本地分享链接"].startswith("ss://"))
        self.assertEqual(rows[0]["本地协议"], "shadowsocks")

    def test_normalize_imported_tags_to_english_updates_route_refs(self):
        base = {
            "inbounds": [{"type": "socks", "tag": "法国-节点", "listen": "127.0.0.1", "listen_port": 31000}],
            "outbounds": [{"type": "vless", "tag": "日本-落地", "server": "x", "server_port": 443, "uuid": "1"}],
            "route": {"rules": [{"inbound": ["法国-节点"], "outbound": "日本-落地"}]},
        }
        normalized, changed = app.normalize_imported_tags_to_english(base)
        self.assertGreaterEqual(changed, 2)
        in_tag = normalized["inbounds"][0]["tag"]
        out_tag = normalized["outbounds"][0]["tag"]
        self.assertNotEqual(in_tag, "法国-节点")
        self.assertNotEqual(out_tag, "日本-落地")
        self.assertEqual(normalized["route"]["rules"][0]["inbound"][0], in_tag)
        self.assertEqual(normalized["route"]["rules"][0]["outbound"], out_tag)

    def test_normalize_imported_tags_with_online_translator(self):
        base = {
            "inbounds": [{"type": "socks", "tag": "法国节点", "listen": "127.0.0.1", "listen_port": 31000}],
            "outbounds": [{"type": "vless", "tag": "日本落地", "server": "x", "server_port": 443, "uuid": "1"}],
            "route": {"rules": [{"inbound": ["法国节点"], "outbound": "日本落地"}]},
        }

        def fake_translator(text: str) -> str:
            if "法国" in text:
                return "france node"
            if "日本" in text:
                return "japan egress"
            return text

        normalized, changed = app.normalize_imported_tags_to_english(
            base,
            use_online_translation=True,
            translator=fake_translator,
        )
        self.assertEqual(changed, 2)
        self.assertEqual(normalized["inbounds"][0]["tag"], "france")
        self.assertEqual(normalized["outbounds"][0]["tag"], "japan")

    def test_build_tag_from_node_remark_uses_translated_remark(self):
        old = app.translate_text_to_english_online
        try:
            app.translate_text_to_english_online = lambda text, timeout_seconds=5: "France Home Broadband"
            tag = app.build_tag_from_node_remark("【一】法国家宽", use_online_translation=True)
            self.assertEqual(tag, "France-Home-Broadband")
        finally:
            app.translate_text_to_english_online = old

    def test_build_tag_from_node_remark_local_glossary_fallback(self):
        tag = app.build_tag_from_node_remark("【一】法国家宽", use_online_translation=False)
        self.assertEqual(tag, "france-home-broadband")


if __name__ == "__main__":
    unittest.main()
