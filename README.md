# sing-box convert (Streamlit MVP)

一个可托管的 Streamlit Web App：批量解析代理分享链接，生成单一汇总 `config.json`（每个远端节点映射为一个本地代理入站，支持 SOCKS5 或 Shadowsocks）。

## MVP 已实现

- 批量输入（每行一个）
- 协议解析：`vless` `vmess` `trojan` `ss` `hysteria2` `tuic` `anytls`
- 兼容解析：优先按现实常见分享格式解析（含 VMess Base64-JSON 与 URI 变体兜底）
- 解析管线：外部解析器优先（若环境存在适配库）+ 本地兼容兜底
- 统一设置：监听地址、起始端口（递增）、统一用户名密码、UDP 开关
- 本地输出可选：`SOCKS5` 或 `Shadowsocks`（默认 `Shadowsocks`）
- Shadowsocks 默认加密：`aes-256-gcm`
- Shadowsocks 输出会生成本地 `ss://...#备注` 分享链接，便于保留节点备注信息
- 失败项不阻塞成功项
- 结果展示：统计、成功映射表、失败原因
- 失败分类：明确区分 `节点缺字段` 与 `未识别变体格式`
- 导出：下载 `config.json`、下载映射 CSV、下载部署说明
- 配置导入：可上传现有 `config.json`，选择“在导入配置基础上追加”
- 导入增强：可选“将节点备注转英文写入 tag”（会同步更新 route 引用）
- 可选在线翻译：支持调用 Google gtx 接口先翻译后写入英文 tag，失败自动回退本地转写
- 追加前审计：会检查导入配置自身冲突（重复 tag、重复 socks 监听、无效 route 引用），有冲突则阻止生成
- 结果区会展示“原配置 SOCKS5 映射（导入）”与“本次新增映射”
- 追加模式下结果区会展示“原配置本地代理映射（socks/shadowsocks）”与“本次新增映射”
- 输出模式：只支持单文件汇总

## 目标 sing-box 版本

- 锁定：`1.10.x`

## 本地运行

```bash
pip install -r requirements.txt
streamlit run app.py
```

## 部署到 Streamlit Community Cloud

1. 将项目推送到 GitHub 仓库
2. 在 Streamlit Cloud 选择该仓库，入口文件填 `app.py`
3. 部署后即可在线使用

## 关于“导出是否自动下载”

在 Streamlit 中，浏览器下载由用户点击 `下载` 按钮触发（`st.download_button`），不是生成后自动静默下载。这是浏览器安全策略的正常行为。

## 外部解析器接入（可选）

如果你有成熟解析库，可提供模块并暴露函数，返回 `dict`：

- `share_link_parser.parse_share_link(link)`
- `xray_uri_parser.parse(link)`
- `subconverter_parser.parse(link)`

应用会自动检测并优先调用；若外部解析失败，会回退到内置兼容解析器。
