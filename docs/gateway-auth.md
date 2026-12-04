# 网关鉴权（企业 IdP 对接说明）

适用范围：`crates/gateway` 公开路由 `/v1/chat`、`/v1/intent`、`/v1/webhook/*`。
实现位置：`crates/gateway/src/auth.rs`（`AuthConfig` + JWT 校验 + 中间件），
挂载位置：`crates/gateway/src/server.rs`（`build_router` 的 `route_layer`）。

> 原则：网关**不自建用户表、不自建 session 表、不做密码登录**。
> 用户身份与 roles 全部来自企业自己的 IdP（OIDC / SAML 转 OIDC / LDAP 转 OIDC）。
> Admin 平面的 Bearer 静态 token 中间件保持不变，与本机制相互独立。

## 1. 三种模式

| `GATEWAY_AUTH_MODE` | 含义 | 适用场景 |
|---|---|---|
| `disabled` | 不鉴权，直接放行 | 本地开发、单测。**必须显式配置** |
| `hmac` | 用静态 secret 验 Bearer JWT（HS256） | 本地联调、测试。**严禁上生产** |
| `jwks` | 用企业 IdP 的 JWKS 验 OIDC JWT | **生产唯一合法模式** |

**缺失或非法配置直接启动失败，绝不静默放行。**
`GatewayServer::new` 会加载配置并记录错误，`run()` 在 bind 之前校验，
失败时进程直接退出并打印原因；即使绕过 `run()`（如只调 `build_router`），
中间件也会对所有受保护路由返回 `503 auth_misconfigured` 并写明原因。

## 2. 配置方式：配置文件 + 环境变量

支持 TOML 配置文件（通过 `GATEWAY_AUTH_CONFIG_FILE` 指定路径），
环境变量（`GATEWAY_AUTH_*`）优先级更高，同名 key 会覆盖文件值。

TOML 示例（`gateway-auth.toml`）：

```toml
mode = "jwks"
jwks_url = "https://idp.贵公司.com/realms/prod/protocol/openid-connect/certs"
issuer   = "https://idp.贵公司.com/realms/prod"
audience = "open-coordex-gateway"
```

环境变量：

```bash
export GATEWAY_AUTH_CONFIG_FILE=/etc/open-coordex/gateway-auth.toml
# 或直接用环境变量（会覆盖文件中的同名项）：
export GATEWAY_AUTH_MODE=jwks
export GATEWAY_AUTH_JWKS_URL=https://idp.贵公司.com/realms/prod/protocol/openid-connect/certs
export GATEWAY_AUTH_ISSUER=https://idp.贵公司.com/realms/prod
export GATEWAY_AUTH_AUDIENCE=open-coordex-gateway
```

各模式必填项（缺任何一项都启动失败）：

- `hmac`：`GATEWAY_AUTH_HMAC_SECRET`（另可选 `GATEWAY_AUTH_ISSUER` /
  `GATEWAY_AUTH_AUDIENCE` 做额外约束）。
- `jwks`：`GATEWAY_AUTH_JWKS_URL`、`GATEWAY_AUTH_ISSUER`、`GATEWAY_AUTH_AUDIENCE`
  三者必填；`jwks_url` 必须是通过 `url` 解析的合法 URL。

`hmac` 模式最小示例（仅测试）：

```bash
export GATEWAY_AUTH_MODE=hmac
export GATEWAY_AUTH_HMAC_SECRET='本地测试用的随机长字符串（勿复用生产密钥）'
```

## 3. 企业 IdP 对接：需要的 claim

网关只消费标准 OIDC JWT claim，**无需在网关侧建用户**：

| claim | 要求 | 说明 |
|---|---|---|
| `sub` | 必需 | 企业内唯一用户标识，透传为 `user_id` |
| `exp` | 必需 | 过期 token 直接 `401`；缺失也直接 `401` |
| `iss` | 必需（jwks）/可选（hmac） | 必须与配置的 issuer 完全一致，否则 `401` |
| `aud` | 必需（jwks）/可选（hmac） | 字符串或数组均可，须包含配置的 audience，否则 `401` |
| roles | 见下 | 映射到 RBAC |

校验顺序：JWT 签名（JWKS kid 匹配 → 对应用 keys 验签；支持
RS256/RS384/RS512，以及对称 `oct` key 对应 HS256/384/512）→ `exp` →
`iss` → `aud`。JWKS 文档缓存 5 分钟；kid 未知时刷新一次再判 `401`。

`kid` 缺失、不支持的 `alg`（如 `none`）、`sub` 为空一律 `401`。

## 4. JWKS 配哪里

把 IdP 的 JWKS（证书）端点填到 `GATEWAY_AUTH_JWKS_URL`。常见 IdP：

- Keycloak：`https://<host>/realms/<realm>/protocol/openid-connect/certs`
- Auth0：`https://<tenant>.auth0.com/.well-known/jwks.json`
- Microsoft Entra ID：`https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys`
- Okta：`https://<domain>/oauth2/<auth-server>/v1/keys`

网关按 `kid` 选 key 并缓存文档 5 分钟；IdP 轮换签名密钥时网关会自动刷新，
无需重启。JWKS 拉取失败、返回非 200、JSON 非法、key 缺失时，
受保护路由返回 **`503 auth_misconfigured` 并写明原因**（便于值班定位是
IdP/网络问题，而不是 token 问题）。

## 5. roles 如何映射到 RBAC

优先级：`roles` > `realm_access.roles`（Keycloak）> `groups`
（Auth0 / Entra ID 常用）。取首个非空列表，去空值、去重。

- Keycloak：在 client mapper 里配 `realm_access.roles` 或自定义 `roles` claim 即可。
- Auth0：用 Action 把用户组写入 `groups`，或直接发 `roles`。
- Entra ID：把 App roles 或组映射到 `groups`/`roles` claim。

含 `admin` 或 `superuser` 的用户会被标记 `is_admin=true`。
校验通过后，中间件把三份扩展注入请求，供下游 handler 使用，
同时复用工作区现有 RBAC 类型：

- `multi_agent_gateway::auth::AuthUser`（`user_id` / `roles` / `is_admin`）
- `multi_agent_governance::rbac::UserRoles`
- `multi_agent_governance::rbac::UserContext`

Admin 平面的静态 token 校验逻辑未动，行为不变。

## 6. 状态码速查

| 场景 | 状态码 | body |
|---|---|---|
| 无 token / 头格式错误 | `401` | `{"error":"unauthorized",...}` |
| token 过期、错签、`iss`/`aud`/`sub` 不符、`kid` 未知 | `401` | `{"error":"unauthorized",...}` |
| 配置缺失/非法导致无法校验（含 JWKS 拉取失败） | `503` | `{"error":"auth_misconfigured","message":"...原因..."}` |
| 启动时配置缺失/非法 | 进程退出（非零） | 日志写明缺哪个 key |

## 7. HMAC 仅限测试

`hmac` 模式只验“持有 secret 即合法”，不代表任何企业身份体系，
**禁止出现在生产配置中**。生产请一律使用 `jwks` 模式对接企业 IdP。
