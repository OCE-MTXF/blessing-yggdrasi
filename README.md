# Blessing Yggdrasil（管理员账号外置登录修复版）

Blessing Skin 6.0.3 的 Yggdrasil / authlib-injector 外置登录插件，修复**管理员与超级管理员账号无法登录**的问题。

- 上游插件：`blessing-yggdrasil` v1.0.0（`namespace: BlessingYggdrasil`，要求 `blessing-skin-server 6.0.3` + `php ~8.6.0`，与 `yggdrasil-api` / `yggdrasil-connect` 冲突）
- 本仓库内容：上游插件原样文件 + 一处权限判断修复（补丁见 `patches/`）
- 线上实例：<https://skin.tps.homes>（接口基址 `https://skin.tps.homes/api/yggdrasil`）

## 问题

上游插件在三处把「能用外置登录的账号」限定为 `User::NORMAL`（`permission === 0`）。而 `App\Security\AccountSecurity::allowsOAuth()` 的语义是「除封禁外均可」，两者不一致，导致：

| 账号权限 | `User` 常量 | 修复前 | 修复后 |
| --- | --- | --- | --- |
| 封禁 | `BANNED = -1` | 403 | 403（仍拒绝） |
| 普通用户 | `NORMAL = 0` | 200 | 200 |
| 管理员 | `ADMIN = 1` | **403** | 200 |
| 超级管理员 | `SUPER_ADMIN = 2` | **403** | 200 |

因为 `Gateway::credentials()` 先判资格、后验密码，管理员账号无论密码是否正确都会收到：

```json
{"error":"ForbiddenOperationException","errorMessage":"Invalid credentials. Invalid username or password."}
```

这与「密码错误」返回完全相同的报文，极难排查。

## 改动

`patches/0001-allow-admin-super-admin-login.patch`（3 处，均可 `patch -p1` 应用）：

| 文件 | 位置 | 修复前 | 修复后 |
| --- | --- | --- | --- |
| `src/Profiles.php` | `eligible()`（第 38 行） | `return $user->permission === User::NORMAL && app(AccountSecurity::class)->allowsOAuth($user);` | `return app(AccountSecurity::class)->allowsOAuth($user);` |
| `src/Sessions.php` | 第 194 行 | `->where('u.permission', User::NORMAL)` | `->where('u.permission', '<>', User::BANNED)` |
| `src/Sessions.php` | `allows()`（第 208 行） | `return $user->permission === User::NORMAL && $this->security->allowsOAuth($user);` | `return $this->security->allowsOAuth($user);` |

安全含义：`allowsOAuth()` 自身已排除 `BANNED`、要求邮箱有效、并在站点开启 `require_verification` 时要求邮箱已验证，因此放开权限位不会放宽封禁/未验证账号。

## 包目录

```
blessing-yggdrasil/          # 只把这 7 个文件放进服务器的插件目录
├── bootstrap.php
├── package.json
└── src/
    ├── Gateway.php
    ├── Profiles.php
    ├── ProtocolFault.php
    ├── Routes.php
    └── Sessions.php
patches/0001-allow-admin-super-admin-login.patch
tools/plugin-digest.py       # 重算插件包树摘要（改代码后必用）
```

## 安装 / 升级

Blessing Skin 的插件加载有**四道闸门**，改文件后必须四件套同步，否则插件静默不加载（`/api/yggdrasil` 变 404）：

1. **文件**：把 `blessing-yggdrasil/` 里的 7 个文件放进 `<PLUGINS_DIR>/blessing-yggdrasil/`（只读、`nlink === 1`）。
2. **包树摘要**：`python3 tools/plugin-digest.py blessing-yggdrasil` 得到新摘要。
3. **审批单** `PLUGINS_APPROVALS_FILE`（如 `/srv/.../identity-approvals.json`）：

   ```json
   {"schema":1,"packages":[{"name":"blessing-yggdrasil","version":"1.0.0","sha256":"<新摘要>"}]}
   ```

   同时 `.env` 里的 `PLUGINS_APPROVALS_SHA256` 必须等于**这个审批单文件自身**的 sha256（否则审批整体视为无效）。
4. **站点选项**：数据库 `bs_options` 中 `option_name = 'plugins_enabled'` 的记录必须与审批单条目**逐字段相等**（`name` / `version` / `sha256`）。

然后重载 PHP-FPM。注意 `php-fpm` 服务的 `CanReload=no` 时 `systemctl reload` 会返回 3（当成失败），应优雅重载主进程：

```bash
kill -USR2 "$(systemctl show -p MainPID --value blessing-production-php.service)"
# 无响应再 systemctl restart blessing-production-php.service
```

## 本实例的实际摘要值

| 版本 | 包树摘要 |
| --- | --- |
| 上游原版 v1.0.0 | `4aa5b141c512b7fb66b859e8c2632b04d7d812a8e1932bc06f13463349e803c7` |
| 本仓库（含 `0001` 修复） | `3b57779ddcffb5122782d257a6ce5c361b9dead1c60a925b26901850fd6345df` |

对应的审批单文件 sha256（`PLUGINS_APPROVALS_SHA256`）：`d2d2a73fea6689eed1672b9bf608ccbac75f0893668c4033e3c07b0f7edfdd84`。

> 摘要算法：`sha256("blessing-skin-plugin-tree-v1\n" + Σ("<文件 sha256>  <相对路径>\n"))`，路径按字节序排序、以 `/` 分隔、行内是两个空格。多一个文件（README、`.gitignore`…）就会变摘要 —— **不要**把本仓库的 `README.md` / `patches/` / `tools/` 拷进插件目录。

## 验证

用临时超级管理员账号跑一次即可（用完删除）：

```text
POST /api/yggdrasil/authserver/authenticate
{"username":"<超管邮箱>","password":"<密码>","clientToken":"","agent":{"name":"Minecraft","version":1}}
=> 200 {"accessToken": ..., "availableProfiles": [...]}
```

`permission = -1`（封禁）应仍为 403。另注意：账号下若没有任何角色（`bs_players` 无记录），登录成功但 `availableProfiles` 为空，启动器会提示没有可选角色 —— 需先在站内创建一个角色。

## 已知事项

- 上游代码的著作权归原作者；本仓库只附带一处最小修复补丁，仓库按 MIT 授权（见 `LICENSE`）。
- 修复后请同时更新站点上的使用教程，说明管理员账号现已支持外置登录。