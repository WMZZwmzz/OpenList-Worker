<div align="center">
  <img src="https://raw.githubusercontent.com/OpenListTeam/Logo/main/logo.svg" width="128" height="128" alt="logo" />

  <p><em>OpenList 是一个多功能的目录列表工具，支持数十种网盘文件挂载和文件预览/下载/分享等功能</em></p>
  <p>本仓库是官方 <a href="https://github.com/OpenListTeam/OpenList">OpenListTeam/OpenList</a> 项目的 TypeScript + Serverless 架构移植版</p>
  <p>基于 Cloudflare Workers / EdgeOne Cloud Function / Alibaba Cloud ESA 运行</p>

<a href="https://github.com/OpenListTeam/OpenList-Worker/blob/main/LICENSE"><img src="https://img.shields.io/github/license/OpenListTeam/OpenList-Worker" alt="License" /></a>
<a href="https://github.com/OpenListTeam/OpenList-Worker/actions/workflows/build-verify.yml"><img src="https://img.shields.io/github/actions/workflow/status/OpenListTeam/OpenList-Worker/build-verify.yml?branch=main" alt="Build status" /></a>
<a href="https://github.com/OpenListTeam/OpenList-Worker/discussions"><img src="https://img.shields.io/github/discussions/OpenListTeam/OpenList-Worker?color=%23ED8936" alt="discussions" /></a>
<a href="https://github.com/OpenListTeam/OpenList-Worker/stargazers"><img src="https://img.shields.io/github/stars/OpenListTeam/OpenList-Worker?color=%23ED8936&logo=github" alt="Stars" /></a>
<a href="https://github.com/OpenListTeam/OpenList-Worker/forks"><img src="https://img.shields.io/github/forks/OpenListTeam/OpenList-Worker?color=%239F7AEA&logo=github" alt="Forks" /></a>


📘 [使用文档](https://doc.oplist.org) · 🌏 [使用文档（中国大陆）](https://doc.oplist.org.cn)  · ⚖️ [使用条款](https://doc.oplist.org/terms)  · 🔒 [隐私政策](https://doc.oplist.org/privacy)

</div>

<div align="center">

[English](readmes/README_en.md) | 简体中文 | [繁體中文](readmes/README_zh-TW.md) | [日本語](readmes/README_ja.md) | [한국어](readmes/README_ko.md) | [Français](readmes/README_fr.md) | [Deutsch](readmes/README_de.md) 

[Português](readmes/README_pt.md) | [Русский](readmes/README_ru.md) | [العربية](readmes/README_ar.md) | [Italiano](readmes/README_it.md) | [हिन्दी](readmes/README_hi.md) | [Español](readmes/README_es.md)

[上游项目](https://github.com/OpenListTeam/OpenList) · [贡献指南](https://github.com/OpenListTeam/OpenList-Worker/blob/main/CONTRIBUTING.md) · [行为准则](https://github.com/OpenListTeam/OpenList-Worker/blob/main/CODE_OF_CONDUCT.md) · [许可证](./LICENSE)

[🌎 全球 Demo](https://new.oplist.org) 　|　 [🇨🇳 中国 Demo](https://new.oplist.org.cn)

</div>

---

## 一键部署

点击下方按钮，即可将本项目一键部署到对应平台：
<div align="center">


| EdgeOne Makers · 国际站 | EdgeOne Makers · 中国站 | Cloudflare Workers · 全球站 | 阿里云 ESA · 中国站 |
| :---: | :---: | :---: | :---: |
| [![使用 EdgeOne 部署](https://cdnstatic.tencentcs.com/edgeone/pages/deploy.svg)](https://edgeone.ai/pages/new?project-name=openlist-tsworker&repository-url=https://github.com/OpenListTeam/OpenList-Worker&install-command=pnpm%20install%20--frozen-lockfile&build-command=pnpm%20run%20build&output-directory=dist&env=JWT_SECRET) | [![使用 EdgeOne 部署](https://cdnstatic.tencentcs.com/edgeone/pages/deploy.svg)](https://console.cloud.tencent.com/edgeone/pages/new?project-name=openlist-tsworker&repository-url=https://github.com/OpenListTeam/OpenList-Worker&install-command=pnpm%20install%20--frozen-lockfile&build-command=pnpm%20run%20build&output-directory=dist&env=JWT_SECRET) | [![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/OpenListTeam/OpenList-Worker) | [![使用阿里云 ESA 部署](readmes/assets/esa-deploy.svg)](https://esa.console.aliyun.com/edge/function/list) |

</div>

> [!IMPORTANT]
> - 在 Cloudflare 平台部署，您需要先 [Fork](https://github.com/OpenListTeam/OpenList-Worker/fork) 本项目，再连接到仓库部署
> - 阿里云 ESA 请在控制台边缘计算和 AI → 函数和 Pages导入本仓库
> - 部署时请填写 `JWT_SECRET`（≥16 随机串，用于 JWT 签名与加密）
> - 数据存储默认自动选择平台自带的持久化后端，其余变量见 [配置变量](https://doc.oplist.org/ecosystem/official_worker/guide_env)
> - 首次部署时设置 `ADMIN_PASS`，站点会自动创建 `admin`。如需自定义初始用户名或站点名，请设置随机的 `SETUP_TOKEN`，通过 HTTPS 向 `POST /api/public/init/setup` 发送 `X-Setup-Token` 请求头及包含 `username`、`password`、`site_title` 的 JSON。初始化完成后可移除该令牌。
> - D1、Durable Objects 和 MySQL 支持跨实例初始化认领及一次性认证记录的原子消费。Cloudflare Workers 使用 KV 作为主库时，可额外绑定名为 `SECURITY_DB` 的专用 D1 数据库。KV 或 Blob 单独使用时，这些操作只有单实例串行保证。若初始化进程在写入期间中断并留下认领，先确认没有实例仍在初始化，再检查主库和认领所在数据库中的 `openlist_setup_claim_v1`。对使用 `SECURITY_DB` 的 KV 或 Blob，成功认领会保留，以覆盖主库数据的传播窗口。重新初始化空主库前需同步重置该认领。
> - 需要由服务器读取本站下载地址的种子操作使用 `OPENLIST_ORIGIN` 指定固定站点来源。可从 `SEED_SOURCE_ALLOWED_HOSTS` 明确授权其他种子来源域名。
> - Node 自托管的 FTP 挂载可启用 `explicit_tls` 接入支持显式 FTPS 的上游。控制连接和数据连接都验证证书并使用 TLS。上游使用私有 CA 时，在 `tls_ca` 中填入 PEM CA 证书。已有挂载保持原传输模式，需主动启用。
> - 前端 CDN 的 `ASSET_URLS` 使用 HTTPS。启用 `ASSETS_ALLOW_CDN_HTML` 时，还需将可信发布产物中 `index.html` 的 SHA-256 填入 `ASSETS_CDN_HTML_SHA256`。
> - 使用 EdgeOne KV HTTP 代理时，须在 Node 云函数和 Edge Function 上配置相同的独立 `EO_KV_PROXY_SECRET`，并在 Node 云函数上配置 `EO_KV_URLS`。
> - SFTP 挂载须填写经独立核对的 `host_key`。启用 TOTP 的账号使用 WebDAV 时须提供登录完成后的 Bearer 令牌，Emby 和 Subsonic 可使用媒体应用密钥。
> - SSO 兼容模式的前端需通过 `/api/auth/sso_exchange?code=…` 在同一浏览器兑换登录令牌。读取启用了 `withSign` 的 STRM 文件时，需提供可访问实际目标的身份。


## 功能简介

OpenList 是一个运行于边缘计算平台的多存储聚合文件列表与管理系统，可将分散在不同网盘、对象存储与协议服务中的文件统一到一个界面，进行浏览、预览、下载与管理。

OpenList-Worker 是官方 [OpenListTeam/OpenList](https://github.com/OpenListTeam/OpenList) 项目的 TypeScript + Serverless 移植版，后端由 Go 重写为运行于 Workers 的 TypeScript 服务，前端保持一致的界面与交互体验。

### 存储聚合

内置 **78 个存储驱动**，开箱即用地挂载各类存储后端：

- **国内网盘**：阿里云盘（开放平台/分享）、夸克网盘（开放平台/UC TV 版）、百度网盘（相册）、115 网盘（开放平台/分享）、123 云盘（开放平台/分享）、天翼云盘（189/PC/TV）、中国移动云盘（139/和彩云）、沃家云盘、迅雷云盘、腾讯微云、蓝奏云、城通网盘、PikPak（分享）、豆包网盘、光鸭云盘、超星小组网盘、联想 NAS 分享、Teambition 网盘、WPS 网盘、阿里文档、HalalCloud、MediaTrack 等
- **国际网盘**：Google Drive（相册）、OneDrive（应用/分享链接）、Dropbox、MEGA、MediaFire、Proton Drive、Yandex Disk、Degoo、Bunny Storage、TeraBox 等
- **对象存储**：S3 兼容（AWS/OSS/COS/MinIO 等）、Cloudflare R2（Workers Binding 直连或 S3 API）、又拍云 USS、Azure Blob、WebDAV、FTP、SFTP、SMB、IPFS 等
- **代码托管**：GitHub、GitHub Releases、CNB Releases
- **网盘程序**：OpenList（分享）、AList V3、Cloudreve V3/V4、Kodbox（可道云）、Seafile、Teldrive、Febbox 等
- **其他驱动**：网易云音乐、Misskey、Emby、Cloudflare 图床等

除上述真实存储外，还提供 `Local`、`Alias`、`UrlTree`、`AutoIndex`、`Strm`、`Crypt`、`Virtual`、`Chunk` 等虚拟/功能型驱动，可用于本地挂载、地址别名、URL 列表、加密存储与分片等场景。

### 核心能力

- **文件管理**：统一目录树浏览，图片 / 视频 / 音频 / 文档 / 代码 / 压缩包在线预览；跨存储上传、批量下载、流式传输与直链跳转；带有效期、密码与权限控制的分享链接。
- **检索与任务**：已索引存储的全文搜索，后台任务队列支持批量与异步处理。
- **外部接口**：WebDAV、S3 兼容协议，以及可被 AI 助手集成的 MCP 端点。
- **访客访问**：新装默认要求登录（`guest` 账号默认禁用）。需要匿名只读时，在「用户管理」里启用 `guest` 即可；存量部署升级后保持原状。是否允许匿名只取决于 guest 账号本身是否启用（与 Go 版一致），没有额外的站点开关，也不是 Cloudflare 控制台的环境变量。
- **权限与认证**：RBAC（用户分组、目录级读写权限、配额），账号密码 + TOTP / WebAuthn / SSO / LDAP。
- **安全与运维**：JWT 会话、CSRF、点击劫持（X-Frame-Options）与 CSP 防护，`/health`、`/healthz` 健康探针。
- **并发去重**：相同目录列表 / 元信息请求只向上游网盘发起一次，其余请求复用结果，减少限流与 CPU 消耗。
- **运行平台**：Cloudflare Workers、腾讯云 EdgeOne Makers、阿里云 ESA、Vercel / AWS Lambda 与 Node.js 容器。
- **数据存储**：Cloudflare D1（SQLite）为主，也支持 KV / Blob / Durable Objects 与外部 MySQL / MariaDB。
- **一键部署**：支持 EdgeOne、Cloudflare Workers、阿里云 ESA 部署按钮 + 安装向导。

---

## 手动部署

<details>
<summary>展开查看前置要求、本地开发与生产部署</summary>

### 前置要求

- Node.js 18+（推荐使用 pnpm）
- Cloudflare 账号（用于部署到 Workers）

### 本地开发

```bash
# 1. 安装依赖
pnpm install

# 2. 按需配置 wrangler.jsonc 中的绑定与变量（JWT_SECRET 见 .dev.vars.example）

# 3. 启动开发服务器（自动拉取官方前端并运行 Worker）
pnpm run dev:unified

# 或仅运行 Worker（不拉取前端）
pnpm run dev:worker
```

### 生产部署

```bash
# 一键部署：构建前端产物 → 部署到 Cloudflare Workers（KV 绑定由 wrangler 自动预配）
pnpm run deploy

# 或直接部署 Worker（跳过前端构建）
pnpm run deploy:worker
```

</details>

---

## 技术架构

### 后端

- **运行环境**：Cloudflare Workers / EdgeOne 云函数 / 阿里云 ESA（Edge Computing）
- **Web 框架**：Hono.js
- **数据库**：Cloudflare D1（SQLite）/ KV / Blob / Durable Objects，或外部 MySQL / MariaDB
- **语言**：TypeScript
- **构建工具**：Wrangler、esbuild

### 前端

- **框架**：SolidJS + TypeScript（官方 [OpenList-Frontend](https://github.com/OpenListTeam/OpenList-Frontend)）
- **UI 库**：Hope UI
- **构建工具**：Vite

### 主题（OpenList Moe）

构建时默认注入 [OpenList Moe](https://github.com/SajunaOo/OpenList-Moe) 的半透明毛玻璃主题（日/夜模式跟随系统），**不含备案号**，产物同源托管在 `theme/openlist-moe/`，详见该目录下的 `UPSTREAM.md`。

- 注入发生在 `scripts/fetch-frontend.mjs` 的 `applyTheme()`：把 CSS/JS 拷进 `dist/`，并写入 `dist/index.html` 的官方占位注释处。
- 关闭：构建时设环境变量 `THEME_MOE=off`。
- **本站样式微调写在 `theme/site-overrides.css`**（构建时拷到 `dist/` 根目录，加载顺序在主题 CSS 之后，因此可直接覆盖主题与官方样式）——不要改 `theme/openlist-moe/` 里的上游产物，否则无法跟随上游更新。当前已有：面包屑首项用 🏠 代替 "Home/首页" 文字；目录区居中提示卡（如 `failed get storage`）去掉官方那层不透明底色，只留外层毛玻璃面板。
- **界面字体**（两个 face 按 `unicode-range` 分工，互不重叠）：
  - 汉字 → `theme/loli-cjk/loli-cjk.woff2`（Heiti TC Light 改版的 CJK 子集，21,112 码位、4.06 MB）
  - 拉丁 → `theme/zenmarugothic/ZenMaruGothic-Medium.woff2`（Zen Maru Gothic Medium 的拉丁子集，346 码位、16 KB；原 TTF 3.6 MB）
  - 两者构建时拷到站点根目录同源提供，`@font-face` 与字体栈写在 `theme/site-overrides.css`；粗体交给浏览器合成，代码区保留官方等宽字体。
  - ⚠️ **loli 不具备再分发授权**：其原始字体版权归 Changzhou SinoType / Apple（`All rights reserved`），文件本身是第三方改版且 license 字段已被抹去。随本仓库提供是站点所有者知情后的决定，**不代表可以自由转用**；对外分发或换站前请换成 OFL 类中文字体（霞鹜文楷、思源黑体等）。
  - Zen Maru Gothic 是日文字体（汉字为日式写法，GSUB 无 `locl` 变体，`lang` 也切不出来），所以只让它负责拉丁。
- 换背景图：改 `applyTheme()` 注入的 `<style>`，覆盖 `--moe-bg-image-desktop` / `--moe-bg-image-mobile`。

已知限制：

- 主题烘在构建产物里，改主题需重新 `pnpm run build` 并部署；后台「设置 → 自定义头部 / 自定义内容」对应的 `customize_head` / `customize_body` 在本 Worker 版**尚未实现**（只被 `/api/public/settings` 回显，填了不生效）。
- 后台改「主色调」不会同步主题强调色（构建期常量兜底）。
- 以子路径部署（`base_path` 非 `/`）时主题的绝对路径 `/OpenList-Moe.min.css` 会失效，根域名部署无此问题。

---


## 部署配置

部署完成后请设置如下变量：

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `JWT_SECRET` | (无) | JWT 令牌签名密钥（≥16 字符） |
| `DB_FORMAT` | `map` | `map`（Json）/ `key`（分 key）/ `sql`（关系表） |
| `DB_DRIVER` | `auto` | 可选 `auto` / `blob` / `cfkv` / `kv` / `d1` / `do` / `mysql` |
| `DB_CIPHER` | `none` | 敏感字段落盘算法，如 `aes-256-gcm` |



完整环境变量，请参阅[配置变量](https://doc.oplist.org/ecosystem/official_worker/guide_env)


## 帮助支持

在使用过程中遇到问题，可通过以下渠道获取帮助：

- 🐛 **提交 Bug 或功能请求**：请前往 [_Issues_](https://github.com/OpenListTeam/OpenList-Worker/issues)
- 💬 **一般性问题与交流**：请前往 [_Discussions_](https://github.com/OpenListTeam/OpenList/discussions) 讨论区

## 开源许可

`OpenList` 是基于 [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.txt) 许可证的开源软件。


## 联系我们

🌐 [@GitHub](https://github.com/OpenListTeam) · ✈️ [Telegram 交流群](https://t.me/OpenListTeam) · ✈️ [Telegram 频道](https://t.me/OpenListOfficial)

## 贡献列表

感谢以下项目及其贡献者：

- [Alist](https://github.com/AlistGo/alist) 项目作者及全体贡献者
- [OpenList](https://github.com/OpenListTeam/OpenList)（Go 版）项目作者及全体贡献者
- 本项目全体贡献者：

[![Contributors](https://contrib.rocks/image?repo=OpenListTeam/OpenList-Worker)](https://github.com/OpenListTeam/OpenList-Worker/graphs/contributors)
