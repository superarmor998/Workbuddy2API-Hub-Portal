# 🌐 WorkBuddy2API-Hub-Portal · 模型门户

<p>
  <img alt="python" src="https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white">
  <img alt="deps" src="https://img.shields.io/badge/runtime%20deps-0-success">
  <img alt="db" src="https://img.shields.io/badge/database-SQLite-003B57?logo=sqlite&logoColor=white">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-blue">
  <img alt="stars" src="https://img.shields.io/github/stars/superarmor998/Workbuddy2API-Hub-Portal?style=social">
</p>

**给 WorkBuddy2API-Hub 网关配一套带用户体系的门户。** 本仓库是独立控制面 + 用户前台，
不改网关源码：注册、邮箱验证码登录、按用户开通 `sk-wb-` API Key、模型广场、
用量洞察、月度配额、套餐与支付、多网关运营后台，全部在门户侧完成。
网关只负责数据面（`/v1/*` 的模型调用），两者仅通过网关**已有的管理面接口**对接。

纯 Python 标准库实现，**零第三方运行时依赖**，SQLite 存储，单文件 `run.py` 入口，
零依赖单页前端（原生 JS + hash 路由）。支持 Docker Compose 与裸机 systemd 两种部署。

![门户首页](assets/01-home.png)

## 📑 目录

- [项目定位](#-项目定位)
- [功能特性](#-功能特性)
- [架构](#-架构)
- [快速开始](#-快速开始)
- [配置说明](#-配置说明)
- [界面预览](#-界面预览)
- [仓库结构](#-仓库结构)
- [API 摘要](#-api-摘要)
- [安全设计](#-安全设计)
- [已知边界](#-已知边界)
- [免责声明](#-免责声明)

---

## 🎯 项目定位

WorkBuddy2API-Hub（网关）本身只暴露 `/v1/*` 模型调用与管理面板，没有用户体系、
没有按用户的 Key、没有用量看板、没有套餐与支付。本门户补齐这些能力，作为
网关前面的**控制面 + 用户前台**运行：

| 角色 | 负责 | 说明 |
|---|---|---|
| **网关（WorkBuddy2API-Hub）** | 数据面 | `/v1/chat/completions`、`/v1/models`、账号池、渠道转发 |
| **门户（本仓库）** | 控制面 + 前台 | 注册登录、Key 开通、用量、配额、套餐、支付、运营后台 |

两者只通过网关**已存在**的接口交互：`POST /panel/login`（面板口令换 `X-Panel-Token`）、
`GET /settings`、`POST /settings/save`（upsert 语义）、`GET /v1/models`、
`GET /usage/recent`、`GET /health`。**不需要改动网关源码，也不会把网关测试矩阵拉进来。**

---

## ✨ 功能特性

| 模块 | 说明 |
|---|---|
| 👤 **用户注册与登录** | 邮箱 + 密码注册，邮箱 OTP 二次验证；支持 TOTP 动态口令；常用设备/常用网络只需密码即可登录 |
| 🔑 **API Key 管理** | 按用户开通 `sk-wb-` Key，支持创建、启停、轮换、查看（敏感操作需 step-up 验证）、删除；Key 只以摘要形式落库 |
| 🏪 **模型广场** | 从网关同步真实模型目录，管理员可配置展示别名、档位（free/plus/pro/ultra）、可见性；新模型默认隐藏，需管理员开放 |
| 📊 **用量洞察** | 按日/按月聚合「用户 × 天 × 模型」，支持按 Key、按模型过滤，近 90 天明细；积分消耗曲线 |
| 💳 **套餐与支付** | 四档套餐（free/plus/pro/ultra），支持支付宝、知微支付；订单幂等创建、零元交付、超时关闭、退款；加量包 |
| 💰 **权益与账本** | 付费周期、升降级折算、三类余额账本（套餐积分 / 赠送 / 加量包），金额恒为整数分；权益事件重放与确定性 Reducer |
| 🌐 **多网关管理** | 网关注册表、健康检测、权重路由、有序回退池、跨网关渠道配置同步；多网关结果聚合 |
| 🔌 **渠道与账号** | 渠道配置与账号缓存同步，只读网关管理面；渠道连通性测试、账号启停 |
| 🎟️ **兑换码** | 批量生成、启停、使用记录；支持积分与套餐兑换 |
| 📣 **站点公告** | 公告 CRUD、启停、按时间展示 |
| 🧾 **审计日志** | 登录、注册、Key 操作、管理操作、支付事件全量审计 |
| 💾 **备份管理** | SQLite 一致性备份、保留清理、安全恢复（进程内门禁）；支持手动备份与按代清理 |
| ⚡ **自计量代理** | `/v1/*` 流式转发到启用的网关，从响应解析 usage 记账；按「Key 摘要 + 套餐档位」限制 RPM / TPM / TPD |
| 🛡️ **安全设计** | scrypt 口令散列、CSRF 令牌、会话管理、限流、安全响应头、TOTP 加密存储、Host/Origin 白名单 |
| 📦 **零依赖部署** | 纯标准库，无需 `pip install`；前端零依赖原生 JS；SQLite 单文件存储 |

---

## 🏗️ 架构

```
浏览器
  │  HTTPS（Nginx 反代，生产建议）
  ▼
┌─────────────────────────────────────────────┐
│  Portal（本仓库，127.0.0.1:8090）            │
│  ├─ api.py          HTTP 路由/会话/CSRF/限流 │
│  ├─ service.py      业务编排（注册/Key/配额） │
│  ├─ store.py        SQLite 存储              │
│  ├─ gateway.py      网关管理面客户端          │
│  ├─ proxy.py        /v1/* 流式转发 + 记账     │
│  └─ web/            零依赖单页前端            │
└─────────────────────────────────────────────┘
  │  管理面（/panel/login、/settings、/v1/models、/usage/recent）
  ▼
┌─────────────────────────────────────────────┐
│  WorkBuddy2API-Hub 网关（数据面）             │
│  /v1/* 模型调用、账号池、渠道转发             │
└─────────────────────────────────────────────┘
  │
  ▼
上游模型服务（OpenAI / Anthropic / Gemini 等）
```

**关键设计：**

- 门户只使用网关**已有**的管理面接口，不 fork、不改网关。
- `POST /settings/save` 默认是「替换语义」——提交里没提到的 Key 会被软删。门户一律带
  `deleted_api_key_ids: []` 走 upsert，且只提交要改的那一行，其余字段留空，
  因此不会把用户手工在面板里配的 realm / 账号白名单 / 名称冲掉。
- 用量数据支持三种来源：`file`（直接读 `usage/usage.jsonl`，Python 网关）、
  `sqlite`（读 `usage/ledger.sqlite3`，Go 网关）、`http`（跨机部署走 `/usage/recent`）。
- 门户自计量代理（`usage.source=portal`）从响应解析 usage 自己记账，不再读网关账本。

---

## 🚀 快速开始

### 前置条件

- Python 3.9+（推荐 3.12）
- 一个已部署的 WorkBuddy2API-Hub 网关，拿到它的管理面板口令

### 本地运行

```bash
# 1. 复制配置模板
cp config.example.json config.json

# 2. 编辑 config.json，至少改这几项：
#    gateway.base_url        → 你的网关地址，例如 http://127.0.0.1:8788
#    bootstrap.admin_email   → 管理员邮箱
#    smtp                    → 真实 SMTP（生产）或 backend=console（开发）

# 3. 设置敏感环境变量
export WB_PANEL_PASSWORD='你的网关面板口令'
export WB_ADMIN_PASSWORD='管理员初始密码'   # 留空则首次启动自动生成，写入 data/bootstrap-admin.txt

# 4. 启动
python run.py --config config.json

# 浏览器打开 http://127.0.0.1:8090
```

首次启动自动建库（`data/portal.db`）、创建管理员、同步网关模型目录。

```bash
python run.py --config config.json --check   # 只自检配置与数据库，不启动
python run.py --config config.json --port 18099   # 覆盖监听端口
python run.py --version
```

### Docker 部署

仓库自带 [Dockerfile](Dockerfile)（`python:3.12-slim`，含健康检查）：

```bash
docker build -t wbportal-hub:local .
cp config.example.json config.json   # 按实际网关地址编辑

docker run -d --name wbportal-hub --restart unless-stopped \
  -p 18090:8090 \
  -v $PWD/config.json:/app/config.json:ro \
  -v $PWD/data:/data \
  -v /path/to/workbuddy2api-hub/usage:/usage:ro \
  -e WB_ADMIN_PASSWORD='管理员初始密码' \
  -e WB_PORTAL_TOTP_KEY='32字节随机hex' \
  wbportal-hub:local

curl http://127.0.0.1:18090/api/health
```

`/usage` 只读挂载的是网关的用量目录（`usage.jsonl` / `ledger.sqlite3`），
不需要用量展示时可以去掉。生产环境建议再套一层 Nginx 反代（443 对外）。

---

## ⚙️ 配置说明

配置文件为 JSON，缺失项按内置默认值补齐。敏感值优先从环境变量读取。

| 配置项 | 默认 | 说明 |
|---|---|---|
| `listen_host` / `listen_port` | `127.0.0.1:8090` | 监听地址；生产由 Nginx 反代对外 |
| `database` | `data/portal.db` | SQLite 路径，相对路径相对配置文件目录解析 |
| `public_url` | 空 | 对外地址；反代后由请求头推导，需固定域名时填写 |
| `allowed_hosts` | `[]` | 主机名白名单；公网部署建议填写 |
| `trusted_proxies` | `["127.0.0.1","::1"]` | 只采信来自这些地址的 `X-Forwarded-*` |
| `gateway.base_url` | `http://127.0.0.1:8788` | 网关地址 |
| `gateway.panel_password_env` | `WB_PANEL_PASSWORD` | 面板口令环境变量名 |
| `gateway.public_base_url` | 空 | 展示给用户的 API 地址，不影响站点 Origin |
| `public_gateway_path` | `/v1` | 门户展示给用户的 API 前缀 |
| `smtp.backend` | `console` | `console`（日志）/ `file`（落文件）/ `smtp`（真实发信） |
| `registration.enabled` | `true` | 是否开放注册 |
| `registration.default_monthly_tokens` | `500000` | 新用户默认月度额度（内部计量单位） |
| `security.cookie_secure` | `auto` | `auto` / `always` / `never` |
| `security.allow_console_otp` | `false` | 仅开发部署可设为 true（生产必须真实发信） |
| `security.allow_private_targets` | `false` | 本地网关部署必须显式设为 true |
| `quota.default_concurrency` | `2` | 每个用户 Key 默认并发上限 |
| `models.new_models_visible` | `false` | 新模型默认隐藏，需管理员开放 |
| `usage.source` | `file` | `file` / `sqlite` / `http` / `portal` |
| `bootstrap.admin_email` | 空 | 管理员邮箱，首次启动创建 |
| `bootstrap.admin_password_env` | `WB_ADMIN_PASSWORD` | 管理员密码环境变量名 |

**环境变量清单：**

| 变量 | 用途 |
|---|---|
| `WB_PANEL_PASSWORD` | 网关面板口令 |
| `WB_ADMIN_PASSWORD` | 管理员初始密码（留空自动生成，写入 `data/bootstrap-admin.txt`） |
| `WB_PORTAL_SMTP_PASSWORD` | SMTP 授权码 |
| `WB_PORTAL_TOTP_KEY` | TOTP 加密密钥（32 字节随机 hex） |
| `WB_PORTAL_TOTP_KEY_FILE` | TOTP 密钥文件路径（与上一项二选一） |

---

## 🖥️ 界面预览

以下截图来自本项目在 127.0.0.1 上的 Docker 实测部署
（容器 `wbportal-hub`，对接 WorkBuddy2API-Hub 网关 `wb-proxy:8788`）。

### 首页

![首页](assets/01-home.png)

### 登录（密码 + 邮箱 OTP / TOTP）

![登录](assets/02-login.png)

### 邮箱验证码校验

![邮箱验证码](assets/03-otp.png)

### 总览（额度 / 调用 / 当前 Key）

![总览](assets/04-dashboard.png)

### 模型广场

![模型广场](assets/05-models.png)

### 用量洞察

![用量洞察](assets/06-usage.png)

### 套餐与充值

![套餐与充值](assets/07-billing.png)

### 接入指南

![接入指南](assets/08-docs.png)

### 账户中心（API Key 管理）

![账户中心](assets/09-account.png)

### 运营后台

![运营后台](assets/10-admin-overview.png)

---

## 🗂️ 仓库结构

```
├─ run.py                     # 启动入口：--config / --check / --version
├─ VERSION                    # 版本号（当前 0.1.0）
├─ config.example.json        # 配置模板
├─ LICENSE                    # MIT
├─ assets/                    # 界面截图
└─ wbportal/                  # 门户包（纯标准库）
   ├─ __init__.py             # 包版本
   ├─ api.py                  # HTTP 层：路由、会话 Cookie、CSRF、限流、静态资源
   ├─ service.py              # 业务层：注册/登录/Key 开通/配额/模型同步/管理操作
   ├─ store.py                # SQLite 存储层（schema v14，40+ 表）
   ├─ config.py               # 配置加载与校验（JSON + 环境变量）
   ├─ gateway.py              # 网关管理面客户端（panel/login、settings、models、usage）
   ├─ gateways.py             # 多网关扇出与聚合
   ├─ gateway_admin.py        # 网关连接校验与健康检测
   ├─ gateway_management.py   # 网关 CRUD 与健康检测（无 HTTP 依赖）
   ├─ gateway_results.py      # 多网关同步结果聚合 helpers
   ├─ proxy.py                # 自计量代理：/v1/* 流式转发 + usage 记账
   ├─ rate_limit.py           # 分档限速（RPM / TPM / TPD）
   ├─ security.py             # 安全原语：scrypt、会话、CSRF、限流、TOTP
   ├─ auth_otp.py             # 邮箱 OTP 挑战与 step-up 验证
   ├─ mailer.py               # 发信：SMTP / file / console 三后端
   ├─ backup.py               # SQLite 一致性备份与安全恢复
   ├─ entitlements.py         # 付费周期、升降级折算、三类余额账本
   ├─ entitlement_events.py   # 权益事件加载与确定性排序
   ├─ entitlement_reducer.py  # 权益事件纯确定性 Reducer
   ├─ period_resolver.py      # 统一周期归属（付费优先，Free 按自然月补空隙）
   ├─ plans.py                # 套餐、模型默认权益、动态权重策略
   ├─ credit_rates.py         # 积分费率
   ├─ pools.py                # 跨渠道有序回退池与用户 Key 白名单
   ├─ channels.py             # 渠道配置与账号缓存同步
   ├─ model_sources.py        # 模型来源、展示别名、网关统一映射
   ├─ ingest.py               # 网关用量账本折叠为「用户×天×模型」聚合
   ├─ usage_ledger.py         # 用量事件规范化与 Key 归属映射
   ├─ payments.py             # 支付订单编排：报价、幂等、零元交付、超时关闭
   ├─ payment_catalog.py      # 支付商品目录
   ├─ payment_channels.py     # 支付通道注册表
   ├─ payment_provider.py     # Provider 协议定义
   ├─ payment_alipay.py       # 支付宝（纯标准库 RSA 签名）
   ├─ payment_zhiweipay.py    # 知微支付
   ├─ invites.py              # 邀请关系与首次成功调用奖励
   ├─ runtime_settings.py     # 运行时设置（后台可改，secret 只写不回显）
   ├─ timeutil.py             # 时间工具（UTC+8 自然日/月）
   └─ web/                    # 零依赖单页前端
      ├─ index.html           # SPA 入口（含 SVG 图标雪碧）
      ├─ app.js               # 主逻辑（hash 路由，CSRF 来自 /api/me）
      ├─ gateway-admin.js     # 多网关管理 UI
      ├─ app.css              # 样式
      └─ favicon.svg          # 站点图标
```

---

## 📡 API 摘要

所有接口返回 `{"ok": true, "data": ...}` 或 `{"ok": false, "error": ..., "message": ...}`。

**公开接口：**

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/health` | 健康检查（含网关状态） |
| GET | `/api/public/config` | 站点配置（脱敏） |
| GET | `/api/public/models` | 公开模型目录 |
| GET | `/api/public/status` | 站点状态 |
| GET | `/api/public/announcements` | 公告 |
| POST | `/api/auth/register/start` | 注册第一步（发验证码） |
| POST | `/api/auth/register/verify` | 注册第二步（验码开通） |
| POST | `/api/auth/login/start` | 登录第一步（密码 + 可选 TOTP） |
| POST | `/api/auth/login/verify` | 登录第二步（邮箱 OTP） |

**用户接口（需登录 + CSRF）：**

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/me` | 当前用户 + CSRF 令牌 + 套餐 |
| GET | `/api/models` | 模型广场 |
| GET | `/api/usage` | 用量聚合 |
| GET | `/api/usage/recent` | 最近调用 |
| GET | `/api/keys` | Key 列表 |
| POST | `/api/keys/create` | 创建 Key |
| POST | `/api/keys/toggle` | 启停 Key |
| POST | `/api/keys/rotate` | 轮换 Key |
| POST | `/api/keys/reveal` | 查看 Key 明文（step-up） |
| POST | `/api/keys/delete` | 删除 Key |
| GET | `/api/payment/products` | 套餐商品 |
| POST | `/api/payment/orders` | 创建订单 |
| POST | `/api/payment/orders/{no}/checkout` | 收银台 |
| POST | `/api/redeem` | 兑换码 |

**管理接口（需 admin）：**

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/admin/users` | 用户列表 |
| GET | `/api/admin/stats` | 运营概览 |
| GET | `/api/admin/channels` | 渠道列表 |
| POST | `/api/admin/channels/sync` | 渠道同步 |
| GET | `/api/admin/pools` | 回退池 |
| GET | `/api/admin/plans` | 套餐配置 |
| GET | `/api/admin/backups` | 备份列表 |
| POST | `/api/admin/backups` | 创建备份 |
| GET | `/api/admin/redeem-codes` | 兑换码管理 |
| GET | `/api/admin/announcements` | 公告管理 |
| GET | `/api/admin/payment/orders` | 订单管理 |

---

## 🔒 安全设计

| 场景 | 措施 |
|---|---|
| 口令存储 | scrypt（N=16384, r=8, p=1），每用户独立盐 |
| 会话 | HttpOnly + SameSite=Lax Cookie，支持 Secure；TTL 168h + 空闲 120min |
| CSRF | 登录后从 `/api/me` 下发令牌，写操作必须携带；公开接口豁免 |
| 登录保护 | 密码 + 邮箱 OTP 二次验证；可选 TOTP；常用设备/网络只需密码 |
| 敏感操作 | step-up 邮箱验证码（查看 Key 明文、改密、支付等） |
| Key 存储 | 只存 SHA-256 摘要，明文仅在创建/轮换时返回一次 |
| 验证码 | 只存 `code_digest`，明文只在发信调用期间存在；有效期 10 分钟，最多 5 次尝试 |
| TOTP | 密钥用 `WB_PORTAL_TOTP_KEY` 加密存储，启动时迁移历史明文 |
| 限流 | 登录 5 次/分钟、注册 8 次/小时/IP、验证码 60s 冷却 + 6 次/小时；代理按 RPM/TPM/TPD |
| Host/Origin | 生产部署必须配置 `allowed_hosts` 或 `public_url`，禁止 fail-open |
| 响应头 | `X-Content-Type-Options`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` |
| 备份恢复 | 进程内门禁，恢复前校验完整性，需确认 |

---

## 📌 已知边界

- 门户是低并发控制面（注册、看用量、管理员操作），HTTP 层用标准库 `http.server`，
  不引入框架；模型调用的数据面不经过这里（除非开启自计量代理）。
- 自计量代理（`proxy.py`）开启后 `/v1/*` 会经过门户转发并记账，适合单网关或小规模部署；
  大规模生产建议让网关直接暴露 `/v1/*`，门户只做控制面。
- SQLite 单文件存储，适合中小规模；超大规模可替换 `store.py` 后端。
- 支付宝 RSA 签名用纯标准库实现（DER 解析 + PKCS#1 v1.5），未依赖 `cryptography`。
- 多网关权重路由是有序回退 + 加权选择，不是负载均衡器。

---

## ⚠️ 免责声明

本软件仅用于个人学习、技术研究，以及你本人拥有处置权的环境。
开始使用即视为已接受全部条款。

- **处置权自担**：使用前请自行确认对操作对象拥有处置权。
- **责任自负**：用途由使用者自行决定并承担相应责任，开发者不参与、不认可任何
  借本项目实施的不当行为。
- **支付功能**：支付模块（支付宝、知微支付）为技术演示，接入真实支付渠道前请自行
  完成合规审查与安全加固。

---

## 📄 License

[MIT](LICENSE) © 2026 superarmor998
