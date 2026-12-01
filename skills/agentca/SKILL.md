---
name: agentca
description: >
  向 agentca 签发服务申请短期 SSH 证书，并用证书在受管服务器上执行命令。
  当任务需要 SSH 登录服务器、环境中存在 AGENT_CERT_SERVER / AGENT_CERT_TOKEN，
  或用户提到 agent-cert、agentca、短期 SSH 证书、服务器登录时使用。
---

# agentca

本 skill 只覆盖 **Agent 侧**：申请证书、等待审批、用证书执行命令。
部署签发机、审批、创建预授权、吊销证书都是运维人员的动作；除非用户明确要求
并确认你有权限，否则不要执行 `agentca init/grant/approve/deny/revoke`。

## 何时使用

- 任务需要 SSH 登录服务器，且 `agent-cert` 在 PATH 中；或
- 环境中有 `AGENT_CERT_SERVER` / `~/.agent-cert/server`，以及
  `AGENT_CERT_TOKEN` / `~/.agent-cert/token`；或
- 用户提到 agentca / agent-cert / 短期 SSH 证书 / 服务器登录。

如果目标服务器不由 agentca 管理，不要使用本 skill。用户只给了主机名、没给登录
用户时，先问清楚用哪个 Unix 用户，不要猜。

`agent-cert` 不在 PATH 时（Windows/Git Bash 很常见），在仓库目录用
`python agent-cert`，不要猜安装路径。操作者给了签发服务 URL、但环境变量未设置时，
写入 `~/.agent-cert/server` 或在命令前设置 `AGENT_CERT_SERVER`；不要扫描网络或尝试随机地址。

## 先确认目标地址

证书里的主机名和实际 SSH 地址是两回事：

- `--host web-01 --user deploy` 决定证书 principal `host-web-01:deploy`；
- 真正 SSH 连接仍需要一个可达的 IP/域名，或 `~/.ssh/agentca_config` 里的别名
  （不要依赖 `~/.ssh/config`，那份配置可能带入永久 IdentityFile）。

可以先查服务端已知的服务器名字、分组和允许用户：

```bash
agent-cert servers
```

这个清单**不包含 IP/端口**，也不是授权；不要从名字猜 IP，不要扫描网络。
如果目标名没有 DNS、没有 SSH 别名，**在发 request 之前**向用户要地址；证书有效期会从批准时开始，
先等地址再申请可以避免 TTL 被浪费。不要编造地址。

如果直接用 IP 连接，主机证书的 principal 必须包含该 IP（或 IP 已在 `known_hosts` 里）；
用别名时，主机证书必须签别名后面的 `HostName`/IP，或设置 `HostKeyAlias`。不要为了绕过
host key 校验而关闭 `StrictHostKeyChecking` 或删除 `known_hosts`。

证书里的名字只用于 principal，实际 SSH 地址可以不同。例如目标名没有 DNS、但 IP
已知且在 `known_hosts` 里：

```bash
agent-cert request --host web-01 --user deploy --ttl 10m --reason "..."
agent-cert ssh --session web-01 -- deploy@203.0.113.5 'id; hostname'
```

先确认 IP 的 host key 已在 `known_hosts`；不要在连接时临时关闭校验。

自定义 SSH 端口时，端口加在 `agent-cert ssh` 的 `--` 之后、目标地址之前：

```bash
agent-cert ssh --session web-01 -- -p 2222 deploy@203.0.113.5 'id; hostname'
```

证书里的 host principal 不需要端口。非标准端口的主机密钥在 `known_hosts` 里是
`[host]:2222` 形式；没有 host certificate 时，先用 `ssh-keyscan -p 2222 host`
把该条目加入 `known_hosts`。`agent-cert config` 生成的 `ssh_config` 也可以直接配合
`ssh -F <config> -p 2222 ...` 或 `scp -P 2222 -F <config> ...` 使用。

## 硬规则

1. 不要生成永久 SSH 密钥、往服务器 `authorized_keys` 追加公钥，或修改服务器的
   SSH 配置。只用 `agent-cert`。
2. 只申请完成任务所需的最小范围：精确的 `--host`；只有任务确实覆盖整组时才用
   `--group`；有效期取够用的最短值。不要“顺手”多申请几台机器。
3. 审批和签发都是人的动作。不要尝试批准自己的申请，不要运行
   `agentca grant/approve/host-cert`，不要读取签发机的 `AGENTCA_HOME`、CA 私钥、
   台账或审计日志。
4. 不要使用其他 session 的证书，也不要把 `AGENT_CERT_DIR` 指到共享目录；保持默认
   `~/.agent-cert`。
5. 不要把 `AGENT_CERT_TOKEN` 或 `AGENT_CERT_GRANT` 打印、写进日志、skill、提示或发给别人。
   需要免环境变量时，用默认的 `~/.agent-cert/token`（0600）；不要把 token 放进 skill。
6. 申请被拒绝就停止，向用户报告拒绝理由。不要换 session 名、换主机或换用户重试。
7. 不要关闭主机密钥校验（`StrictHostKeyChecking=no`、
   `UserKnownHostsFile=/dev/null`），也不要忽略 host key 警告。
8. 默认不要用 `root`。只有用户明确要求、且服务器确实为该用户配置了 principal 时
   才使用。`agent-cert servers` 的 `users` 只是目录信息，不是 principal 保证；不能仅凭它推断用户可用。
9. 如果用户要求“永久密钥”或“直接加到 authorized_keys”，说明这个工具只发短期证书；
   不要把生成永久密钥当作 fallback，除非用户明确改变方案。
10. 审批可能通过 ntfy/手机完成。不要向审批 topic、账号或回调地址发布消息，
    也不要尝试读取审批结果；只通过 `agent-cert` 查询申请状态。
11. `server_register_token`、`server-setup.sh`、`agentca servers --script` 都是签发机
    管理员的动作，不在 Agent 环境里；不要读取、生成或使用服务器注册令牌。

## 环境变量

| 变量 | 含义 |
|---|---|
| `AGENT_CERT_SERVER` | 签发服务地址；设置后优先于 server 文件 |
| `AGENT_CERT_SERVER_FILE` | 服务地址文件，默认 `~/.agent-cert/server` |
| `AGENT_CERT_TOKEN` | 签发服务 API 令牌；设置后优先于 token 文件 |
| `AGENT_CERT_TOKEN_FILE` | token 文件，默认 `~/.agent-cert/token`（0600） |
| `AGENT_CERT_SESSION` | 默认 session 名 |
| `AGENT_CERT_GRANT` | 可选的预授权令牌 |
| `AGENT_CERT_DIR` | 本地状态目录，默认 `~/.agent-cert` |
| `AGENT_CERT_CACERT` | 签发服务使用自签 TLS 证书时的 CA 文件 |
| `AGENT_CERT_HOST_CA` | 可选：固定主机证书 CA 公钥（文件或内容）；不设置则用签发服务返回的 host CA |

如果 `agent-cert` 不存在，或 `AGENT_CERT_SERVER` 未设置且默认地址连不上，先报告
环境问题，不要扫描网络或尝试随机地址。

## 流程

### 1. 确定 session（可省略）

整个任务复用一个稳定的 session 名，例如 `task-<id>` 或用户给的名字。不要把同一个
session 用于不相关的任务。

- 单主机申请可以省略 `--session`，默认使用主机名；
- 本地只有一个 session 时，`agent-cert ssh` / `config` 也可以省略 `--session`；
- 同一 Agent 并发多个任务时，显式传 `--session` 区分。
- 同名 session 已过期时可以直接重新申请；它会替换过期状态，不要复用其他 session 的证书。

```bash
# 只有并发任务才建议显式设；否则不要留下一个覆盖主机名的旧值
export AGENT_CERT_SESSION="task-<id>"
```

单主机、单任务时优先直接省略 `--session`，让 tool 用 host 名。

如果用户给了预授权令牌，让它留在 `AGENT_CERT_GRANT` 中，不要 echo 出来。

### 2. 申请证书

```bash
agent-cert request \
  --session "$AGENT_CERT_SESSION" \
  --host web-01 \
  --user deploy \
  --reason "部署 v2.3 并检查 nginx"
```

- 每台目标服务器加一个 `--host`。只有任务确实覆盖整个分组时才用 `--group`。
- `--reason` 会显示给审批人；写清楚要做什么，但不要放密码、令牌或其他敏感数据。
- `--user` 是准备登录的 Unix 账户，**必填**，会发送到签发服务并绑定证书 principal：
  `--host web-01 --user deploy` 得到 `host-web-01:deploy`。服务端按该用户的 principals
  文件决定是否接受；同一张证书不能用于其他用户。审批人也会看到这个用户。
- 默认有效期由签发服务决定（通常 2h）。任务更短时可以传 `--ttl 30m`，不要申请比
  实际需要更长的有效期。
- 命令会阻塞等待审批（默认最长 900 秒）。告诉用户正在等待；不要把它放到后台然后
  假设已经有权限。
- `agent-cert request` 的 stderr 是状态，stdout 是私钥路径；通常不需要用 stdout，
  直接用 `agent-cert ssh`。

如果环境中有预授权令牌，范围内的申请会自动签发。输出里出现
`说明: ...已转为人工审批` 表示预授权没有覆盖这次申请；继续等人工审批，不要为了
命中预授权而改小范围或改 session 名。

### 3. 使用证书

```bash
agent-cert ssh --session "$AGENT_CERT_SESSION" -- deploy@web-01 \
  'systemctl status nginx --no-pager'
```

- 远程命令放在 `--` 之后，并用引号包住，避免本地 shell 展开。
- 每次 SSH 尽量执行一条非交互命令；需要多条时用 `&&` 或通过 stdin 传一个小脚本。
  除非用户明确要求，不要开交互式 shell。
- 生成的 ssh_config 已固定本 session 的私钥和证书，关闭密码/键盘交互认证，也不会
  转发 agent。不要自己改这些选项。
- 长任务开始前可以检查：

```bash
agent-cert status --session "$AGENT_CERT_SESSION"
```

证书过期就重新申请；不要尝试延长或复用其他 session 的证书。

### 4. 传文件

`agent-cert ssh` 只是便捷封装；生成的 `ssh_config` 是标准 OpenSSH 配置，`scp`/`sftp`/`rsync`
可以直接复用：

```bash
CFG="$(agent-cert config --session "$AGENT_CERT_SESSION")"
scp -F "$CFG" ./local.txt deploy@web-01:/tmp/
rsync -e "ssh -F $CFG" -av ./dir/ deploy@web-01:/tmp/dir/
```

Windows PowerShell：

```powershell
$cfg = python agent-cert config --session $env:AGENT_CERT_SESSION
scp -F $cfg .\local.txt deploy@web-01:/tmp/
```

不要为了传文件生成永久密钥，也不要把 `AGENT_CERT_DIR` 指到共享目录。

### 5. 清理

`agent-cert clean` 只清理已过期的 session 状态，会保留有效证书和仍在等待审批的
session。只在用户要求或本地状态明显堆积时运行，不要把它当成访问流程的一部分。

## 失败处理

| 现象 | 处理 |
|---|---|
| HTTP 401 / unauthorized | `AGENT_CERT_TOKEN` / `~/.agent-cert/token` 缺失或错误；让用户检查。 |
| Connection refused / timeout | 签发服务没启动或隧道没开；报告，不要猜地址。 |
| 退出码 3：等待审批超时 | 申请仍在待审批；告诉用户，等他们就绪后重新申请。 |
| 退出码 4：被拒绝 | 报告拒绝理由，停止；不要换方式重试。 |
| 退出码 5：证书过期 | 重新申请。 |
| `Permission denied (publickey)` | 目标用户/principal 或服务器配置不接受这张证书；报告，不要尝试其他用户。 |
| Host key verification failed | 可能是服务器 host certificate 未安装/过期、principal 与连接名不匹配，或 CA 不对；报告，不要关闭校验或删 known_hosts。 |

## 汇报内容

向用户报告申请编号、获批目标、到期时间和远程命令结果。不要把令牌、私钥或完整
证书贴进汇报。

## 边界

- 本 skill 不负责装机、配置 `sshd` 或分发 KRL。
- 本 skill 不负责创建/审批/吊销证书。
- 如果用户要求你管理签发机，把它当作另一个明确授权的任务处理，先确认权限。
