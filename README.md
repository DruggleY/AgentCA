# agentca：给 AI Agent 签发短期 SSH 证书

[English](README.en.md) | 中文

> **状态：实验性项目，未经独立安全审计，也没有完整自动化测试。**
> 适合个人/隔离环境先验证；生产环境请先审计签发机、审批链路和服务器 sshd 配置。

每个 Agent session 要连服务器时，不再生成一把永久公钥然后加到 `authorized_keys`，
而是向 agentca 申请一张**短期证书**：

```
Agent 生成临时密钥对 ──公钥+申请范围──▶ agentca 签发服务 ──▶ 你审批（或命中预授权）
                                                │
Agent ◀────────── 短期证书（只含批准的服务器）─────┘
   │
   └── ssh ──▶ 服务器：检查 CA 签名 / 有效期 / principal / 吊销名单
```

- **服务器端低维护**：服务器只配置一次"信任这个 CA"，之后新 session 不需要改服务器文件；
  但 host certificate 到期需重签，吊销信息通过 session `known_hosts` 的 `@revoked` 分发。
- **范围由服务器强制**：证书里写的是 `host-web-01:deploy`，就只能以 deploy 登 web-01，Agent 改不了。
- **自动过期**：默认 2 小时，到期即失效，不需要清理。
- **台账**：每张证书对应哪个 session、谁批准、能登哪些机器、何时过期，都有记录；
  服务器 sshd 日志也会记下证书 ID（如 `agent:agent-a:deploy:sess-a:#1`），两边能对上。

## 文件

| 文件 | 运行位置 | 作用 |
|---|---|---|
| `agentca.py` | 签发机（专用用户） | 签发服务 + 审批/台账/预授权/吊销命令。Python 3.11+ |
| `agent-cert` | Agent 所在机器 | 申请证书、用证书 ssh。Python 3.8+ |
| `skills/agentca/SKILL.md` | Agent 所在机器 | Agent Skill：告诉 Agent 何时、如何申请和使用证书 |
| `server-setup.sh` | 每台服务器（root） | 让服务器信任 CA，配置 principal |
| `cloud-init.example.yaml` | 新服务器 | 开机自动执行 server-setup.sh 的示例 |

只依赖标准库和 OpenSSH 的 `ssh-keygen`，无需安装第三方包。

`agent-cert` 运行在 Agent 机器上，支持 Linux、macOS 和 Windows（需要 OpenSSH 客户端）；
`server-setup.sh` 是 Linux/bash 脚本；`agentca.py` 生产环境建议跑在 Linux 专用用户下。
Windows 上 `agent-cert ssh` 会等待 ssh 子进程并透传退出码和输出。

---

## 安全前提（务必先读）

**CA 私钥就是所有服务器的钥匙。** 如果 Agent 能读到 CA 私钥或台账数据库，它就能给自己签任意证书，整个设计就失效了。所以：

1. 用一个**专用系统用户**（下文是 `agentca`）运行签发服务，CA 私钥和数据库只有这个用户能读（`init` 会自动设成 0700）。
2. Agent 运行的用户**不能** sudo 成 `agentca`，也不能有免密 sudo。
3. 更稳妥的做法是把签发服务放在另一台机器上，Agent 通过网络申请（见下文"远程访问"）。
4. 证书只管"Agent 拿到了什么"。如果 Agent 和你用同一个系统用户运行，它仍然能直接用你自己 `~/.ssh` 里的私钥登录服务器。要彻底收口，就让 Agent 跑在单独的用户、容器或机器里。
5. 当前版本选择**低维护方案**：CA 私钥是 `0600` 文件，没有口令、没有 ssh-agent/HSM 依赖。安全边界靠专用用户、隔离机器、全盘加密和最小权限。若要求更高，再升级到硬件/HSM；普通个人环境不值得为此增加日常运维。

---

## 快速开始

### 1. 签发机：初始化

```bash
sudo useradd -r -m -d /var/lib/agentca -s /usr/sbin/nologin agentca
sudo install -d /opt/agentca
sudo cp agentca.py server-setup.sh /opt/agentca/
sudo chmod 755 /opt/agentca/agentca.py

# 便捷别名（加到你自己的 shell 配置里）
alias agentca='sudo -u agentca env AGENTCA_HOME=/var/lib/agentca /opt/agentca/agentca.py'

agentca init
```

`init` 会输出 **CA 公钥**（下发到服务器）、兼容用的 **API 令牌**、共享 **服务器注册令牌**，
并自动生成独立的 **host CA**。日常给每个 Agent 创建独立 token：

```bash
agentca tokens --create agent-a
```

配置文件位于 `/var/lib/agentca/config.toml`，可调整默认/最长有效期、服务器清单、通知命令等。

### 2. 启动签发服务

用 systemd 常驻（`/etc/systemd/system/agentca.service`）：

```ini
[Unit]
Description=agentca SSH certificate signer
After=network.target

[Service]
User=agentca
Environment=AGENTCA_HOME=/var/lib/agentca
ExecStart=/usr/bin/python3 /opt/agentca/agentca.py serve
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now agentca
```

另开一个终端运行审批界面，有新申请时会逐条询问：

```bash
agentca watch
```

想要桌面通知，在 `config.toml` 里设置 `notify_command = ["notify-send", "agentca"]`（Linux）。

### 3. 服务器：信任 CA

每台服务器执行一次（幂等，可重复执行）：

```bash
sudo ./server-setup.sh \
  --server https://cca.example.com \
  --ca-fingerprint "SHA256:..." \
  --user deploy --create-user \
  --name web-01 --group web --group prod
```

`--server` 会请求 `GET <URL>/v1/ca` 拉取 CA 公钥，**必须同时提供
`--ca-fingerprint`**（签发机上执行 `agentca ca-pubkey --fingerprint`）。也可以继续用
`--ca-pubkey`/`--ca-pubkey-file` 离线指定，或轮换 CA 时同时传入多把旧/新公钥。
显式提供 CA 公钥时，`--server` 只用于登记 servers 清单。

执行后，`deploy` 用户会接受 principal `host-web-01:deploy`、`group-web:deploy`、`group-prod:deploy`。
每个用户只接受带自己用户名后缀的 principal；`root` 不会因为 `deploy` 的证书而放行。

> 兼容性：这个格式与早期 `host-web-01` 不同。升级后必须对**所有服务器**重跑
> `server-setup.sh`；旧格式的证书在重跑后不再被接受。`agent-cert request` 也必须带
> `--user`。
不写 `--name` 时默认使用 `hostname -s`。脚本主要影响证书登录，原有的
`authorized_keys` 登录方式通常不受影响；但它会向主 `sshd_config` 插入
`Include /etc/ssh/sshd_config.d/*.conf`，可能启用之前未生效的其他 drop-in。

脚本最后还会列出本机未签的 host 公钥；按“主机证书”一节签发后重跑，客户端就不再需要
手工维护 `known_hosts`。

重复执行会按当前 `--name`/`--group` **重写**该用户的 `host-*`/`group-*` 行：机器改名或
移出分组后，旧 principal 不会残留。手工添加的 `host-`/`group-` 行也会被移除；注释等
其他行保留。

**存量服务器**，用 Ansible 批量执行：

```bash
ansible web -b -m script -a "server-setup.sh --server https://cca.example.com --ca-fingerprint 'SHA256:...' --user deploy --create-user --name {{ inventory_hostname_short }} --group web"
```

或者简单循环：

```bash
for h in web-01 web-02 db-01; do
  scp server-setup.sh "$h":/tmp/ && ssh "$h" "sudo bash /tmp/server-setup.sh --server https://cca.example.com --ca-fingerprint 'SHA256:...' --user deploy --name $h --group web"
done
```

**新服务器**：把上面的命令放进 cloud-init（参考 `cloud-init.example.yaml`）、基础镜像或 Terraform 的 user_data，开机即生效。

> 分组的意义：给 Agent 批准 `--group web`，它就能登所有 web 机器，包括以后新加的。

### 4. Agent 环境

Linux/macOS 把 `agent-cert` 放到 PATH 里；Windows 没有扩展名的 Python 文件不能直接当命令，
用 `python agent-cert`（需要在该仓库目录下），或把包含 `agent-cert` 与 `agent-cert.cmd`
的目录加入 PATH。客户端配置二选一：文件（推荐）或环境变量。

推荐用两个文件，不需要每个 shell 配环境变量：

```bash
# 每个 Agent 一个 token（在签发机上执行一次，token 只显示一次）
# agentca tokens --create agent-a
mkdir -p ~/.agent-cert && chmod 700 ~/.agent-cert
printf '%s\n' 'https://cca.example.com' > ~/.agent-cert/server
printf '%s\n' '<token>' > ~/.agent-cert/token
chmod 600 ~/.agent-cert/token

# 只有本机 SSH 隧道时才用：
# printf '%s\n' 'http://127.0.0.1:8740' > ~/.agent-cert/server

# 也兼容环境变量；环境变量优先于文件：
# export AGENT_CERT_SERVER=... AGENT_CERT_TOKEN=...

# 可选：固定主机证书 CA（不设置则使用签发服务返回的 host_ca_pubkey）
# export AGENT_CERT_HOST_CA=/path/to/host_ca.pub
```

旧的 `config.toml` 里的 `api_token` 仍可作为兼容/管理员 token；日常应给每个 Agent
发独立 token，这样待审批列表、证书 Key ID 和审计里都能看到是哪个 Agent。Agent 名称
不能伪造其他 Agent 的 token；旧共享 token 只建议用于临时迁移。

```bash
agentca tokens                  # 列出
agentca tokens --create agent-a # 只打印一次
agentca tokens --revoke agent-a
```

### 5. Agent Skill（推荐）

仓库自带 `skills/agentca/SKILL.md`。把它放到 Agent 的 skill 目录，Agent 在需要
连服务器时会自动读取：

- Claude Code：`mkdir -p ~/.claude/skills && cp -r skills/agentca ~/.claude/skills/`
  （个人），或放到项目的 `.claude/skills/agentca`。
- omp：`mkdir -p ~/.omp/agent/skills && cp -r skills/agentca ~/.omp/agent/skills/`。
- 其他 Agent 框架：按它的 skill/instructions 目录放；不支持 skill 时，把
  `SKILL.md` 内容粘进系统提示。

这个 skill 只覆盖 Agent 侧申请和使用证书；签发机的部署、审批、`grant`、`revoke`
仍由人操作。

---

## 日常使用

### 方式一：每次人工审批

Agent 执行：

```bash
agent-cert request --session sess-a --host web-01 --user deploy --reason "部署 v2.3"
```

你在 `agentca watch` 里会看到：

```
新的 SSH 证书申请:
  #12  session=sess-a  状态=pending
      用户:     deploy
      目标:     host-web-01:deploy
      有效期:   2h
      理由:     部署 v2.3
      密钥指纹: SHA256:TYpn...
  [y] 批准  [n] 拒绝  [t] 修改有效期后批准  [s] 跳过 >
```

批准后，Agent 会自动拿到证书，然后执行：

```bash
agent-cert ssh --session sess-a -- deploy@web-01 'systemctl status nginx'
```

重新申请时，新密钥先写入临时文件，只有获批后才替换旧证书。被拒绝、等待超时或
网络失败不会丢掉当前仍然有效的证书。

单主机申请可以省略 `--session`，默认使用主机名；`ssh`/`config` 在本地只有一个
session 时也可以省略 `--session`。并发多个任务时再用 session 区分。

`agent-cert ssh` 只是便捷封装；`request` 生成的 `ssh_config` 是标准 OpenSSH 配置，
`scp`/`sftp`/`rsync` 可以直接复用：

```bash
CONFIG="$(agent-cert config --session sess-a)"
scp -F "$CONFIG" ./local.txt deploy@web-01:/tmp/
sftp -F "$CONFIG" deploy@web-01
rsync -e "ssh -F $CONFIG" -av ./dir/ deploy@web-01:/tmp/dir/
```

Windows PowerShell：

```powershell
$cfg = python agent-cert config --session sess-a
scp -F $cfg .\local.txt deploy@web-01:/tmp/
```

如果不想每次给 Agent 服务器 IP、端口和用户，在 Agent 自己的
`~/.ssh/agentca_config` 里加别名即可；`agent-cert` 生成的配置只 `Include` 这个文件，
不会把 `~/.ssh/config` 里的永久密钥带进 session：

```sshconfig
Host web-01
    HostName 192.0.2.10
    Port 22
    User deploy
```

之后：

```bash
agent-cert request --session web-01 --host web-01 --user deploy
agent-cert ssh --session web-01 -- web-01 'hostname'
```

Agent 只需要知道 `web-01`；IP、端口、用户由它自己的 SSH 配置决定。
如果以后启用主机证书，别名也要出现在 `host-cert --name` 里，否则 host key
校验会按连接名失败。

也可以不开 `watch`，改用 `agentca pending` / `agentca approve 12` / `agentca deny 12 --reason ...`。

#### 手机审批（ntfy，可选）

`agentca serve` 可以把申请推到手机，并订阅手机回传的批准。审批方向是 **outbound**：
签发机主动连 ntfy 发布/订阅，不需要给审批单独开入站端口。Agent 提交申请的入口
仍然按原来的 HTTP/SSH 隧道方式配置。

先在 ntfy 服务器上建两个**私有** topic：

- `agentca-req-<random>`：签发机写，手机读；
- `agentca-appr-<random>`：手机写，签发机读。

ntfy 的用户和 token 权限配置见
<https://docs.ntfy.sh/config/#access-control>。再用三个 token：

- `ntfy_signer_token`：签发机用，能写 request topic、读 approval topic；
- `ntfy_phone_read_token`：手机 App 订阅 request topic，只读；
- `ntfy_phone_write_token`：只写 approval topic。这个 token 会嵌入通知 action；即使
  泄露，攻击者也只能往 approval topic 发垃圾，不能读申请、也不能伪造有效 HMAC。

`ntfy_phone_read_token` 只填在手机 ntfy App 的订阅里，**不要写进签发机的 config.toml**；
签发机不需要它。

在 `config.toml` 里启用：

```toml
approval_backend = "ntfy"
approval_secret = "..."          # 新 init 会自动生成；旧配置手动加
ntfy_server = "https://ntfy.example.com"
ntfy_request_topic = "agentca-req-xxxxxxxx"
ntfy_approval_topic = "agentca-appr-xxxxxxxx"
ntfy_signer_token = "..."
ntfy_phone_write_token = "..."
```

公共 `ntfy.sh` 没有 token 时，设 `ntfy_public = true` 并留空两个 token；此时
request topic 本身就是审批凭据，知道 topic 的人能看到申请并点击 Approve/Deny。
只用于测试或非敏感主机名，topic 要足够随机，泄露后立即更换。

手机上的 ntfy App 订阅 `ntfy_request_topic`（用 `ntfy_phone_read_token`）。收到申请后通知里会有
**Approve / Deny** 两个按钮；点按钮会把
`approve:<申请号>:<nonce>:<HMAC>` 发到 `ntfy_approval_topic`，`agentca serve` 校验后
签发或拒绝。`agentca watch` 仍然可以同时用。

安全注意：

- 每个待审批请求生成一次性 nonce 和 HMAC，绑定 session、Unix 用户、目标、TTL、密钥指纹；
  重放、篡改、过期都会被拒绝。
- `ntfy_phone_write_token` 只放在签发机配置和通知 action 里，不进入 Agent 环境；
  即使泄露，攻击者也只能往 approval topic 发垃圾，不能伪造有效 HMAC。
- `ntfy_phone_read_token` 能读到申请和 action 里的审批 token，等同于审批能力；
  只放在手机上，不要写进签发机配置、Agent 环境或日志。
- `ntfy_server` 用 HTTPS；明文 HTTP 会让 topic、token 和审批内容在网络上可见。
- ntfy 默认不是端到端加密，request topic 里有主机名、session、理由。用自建/私有
  ntfy，不要把敏感主机名发到公共 `ntfy.sh`。
- 手机丢了要轮换 `ntfy_phone_read_token` 和 `ntfy_phone_write_token`；
  `approval_secret` 轮换会让所有未审批请求的手机按钮失效。
- 审批有效期跟 `pending_timeout` 一致；超时后按钮也不会生效。

这个后端是 ntfy 专用；其他手机审批服务的协议不同，没有直接接入。

### 方式二：预授权（开始一个 session 前先划好范围）

```bash
agentca grant --session sess-b --user deploy --host web-01 --host web-02 --max-ttl 1h --expires 8h
# 输出: AGENT_CERT_GRANT=agt_xxxxxxxx
```

默认预授权只签发 **1 次**、2 小时内有效；`--max-uses 0` 表示不限次数。预授权也绑定
`--user`，不能拿 deploy 的 grant 去申请 root 证书。

把这个令牌交给该 session 的 Agent（例如写进它的环境变量）。在范围内的申请会**自动签发**，无需你实时审批：

```bash
AGENT_CERT_GRANT=agt_xxx agent-cert request --session sess-b --host web-01 --user deploy
```

超出范围（换了服务器、有效期太长、session 名不对）的申请会自动转为人工审批，并在 `watch` 里注明原因。
令牌只显示一次，数据库里只保存它的哈希。用 `agentca grants` 查看，用 `agentca revoke-grant N` 作废。

### 主机证书（解决新服务器 host key 不信任）

不要把 `StrictHostKeyChecking` 关掉。正确做法是给服务器签 **host certificate**：
客户端会在 session `known_hosts` 里额外信任签发主机证书的 CA，新服务器装好后不需要
一台台补 `known_hosts`。

1. 在服务器上跑 `server-setup.sh`。脚本会打印未签的 host 公钥，例如
   `/etc/ssh/ssh_host_ed25519_key.pub`。把这个 `.pub` 文件拷到签发机。

2. 在签发机签主机证书（`init` 已自动创建独立的主机 CA，不需要额外初始化）：

```bash
agentca host-cert \
  --name web-01 \
  --name web-01.example.com \
  --pubkey-file ssh_host_ed25519_key.pub \
  --out ssh_host_ed25519_key-cert.pub
```

`--name` 必须包含客户端实际连接时使用的名字（短名、FQDN、IP 都要分别加）。
默认有效期 90 天，`--ttl` 可改，最长 365 天。

3. 把生成的 `*-cert.pub` 放回服务器对应 host key 旁边，例如：

```bash
scp ssh_host_ed25519_key-cert.pub web-01:/tmp/
ssh web-01 'sudo install -m 0644 /tmp/ssh_host_ed25519_key-cert.pub \
  /etc/ssh/ssh_host_ed25519_key-cert.pub'
```

4. 重跑 `server-setup.sh`。脚本会检测 `/etc/ssh/ssh_host_*_key-cert.pub`，校验它是
   host certificate，然后写入 `HostCertificate` 并 reload sshd。证书和 host key 不匹配
   时 `sshd -t` 会失败并回滚。

5. Agent 重新 `agent-cert request`。签发服务的响应会带 CA 公钥，`agent-cert` 会在
   session 目录生成：

```text
known_hosts: @cert-authority * <CA 公钥>
ssh_config:  UserKnownHostsFile <session>/known_hosts [~/.ssh/known_hosts]
             StrictHostKeyChecking yes
             UpdateHostKeys no
```

之后连接到任何带有效 host certificate 的服务器都能通过校验；既没有证书、又不在
已知 `known_hosts` 里的新服务器会失败关闭，而不是静默接受。

注意：

- 主机证书使用**独立的 host CA**，与用户证书 CA 分开。`init` 自动生成
  `/var/lib/agentca/host_ca` 和 `host_ca.pub`；`host-cert` 只用 host CA。
- **主机证书的 principal 必须匹配客户端连接的主机名/IP**；用别名或 FQDN 时，
  签发时把对应名字加进 `host-cert --name`。
- `server-setup.sh` 的 `--name web-01` 同时决定用户证书 principal 的前缀 `host-web-01:<user>`；不要让
  主机证书的 FQDN 反过来改掉它。`host-cert --name` 是独立的，可以同时签
  `web-01`、`web-01.example.com` 和 IP。
- 主机证书默认 90 天，过期会表现为 `Host key verification failed`。台账里能看到 serial：
  `agentca host-certs`；需要立即吊销时：
  `agentca host-certs --revoke <serial>`。Agent 下次申请证书时会收到 `@revoked` 行。
- 不要把 host 私钥放进镜像/备份的公共位置。
- 服务器如果有多个 host key（ed25519/RSA/ECDSA），建议都签；只签一个时 sshd 可能
  协商到未签的 key。`server-setup.sh` 会提示哪些还没签。
- 已有 session 需要重新 `agent-cert request` 一次，才会生成带 `@cert-authority` 的
  session `known_hosts`。
- 如果 `~/.ssh/known_hosts` 里还有该主机的旧 key，可能与新 host certificate 冲突；
  删掉旧条目，或让 Agent 只用 session 的 `known_hosts`。
- CA 轮换后，已有 host certificate 需要用新 CA 重签；客户端换用新 CA 后旧 host cert
  会失效。
- `AGENT_CERT_HOST_CA` 可以固定 **host CA** 公钥（文件或内容），避免依赖签发服务响应；
  不设置时使用响应里的 `host_ca_pubkey`。`agentca ca-pubkey --host` 可打印它。
- 用户 CA 和 host CA 可以独立轮换；轮换 host CA 只影响 host certificate，不需要重签
  用户证书。旧的 `ca_pubkey` 不再用于主机校验。

### servers 清单

服务器注册只保存 `name`、`groups`、`users`、`created`、`last_seen`，**不保存 IP、端口或地址**。

签发机上：

```bash
agentca servers                 # 名字、分组、用户、最后登记时间
agentca servers --json
agentca servers --remove web-01 # 移除登记；之后可重新注册
```

推荐用下面的一次性注册脚本；`agentca servers --token` 仍保留共享令牌，仅用于兼容/手工
迁移，日常不要再把同一个令牌发给多台服务器。

Agent 侧：

```bash
agent-cert servers
agent-cert servers --json
```

### 一键注册脚本（推荐）

签发机把 **server URL + 一次性服务器令牌 + 当前 `server-setup.sh`** 打包成一个脚本。
一条命令生成一台服务器的脚本：

```bash
agentca servers --script --name web-01 --out /var/lib/agentca/register-web-01.sh
# server_url 可以写在 config.toml，也可以用 --server 临时指定
```

这个令牌：

- 绑定 `name=web-01`
- 1 小时内有效
- 成功注册一次后立即失效
- 不能拿去注册别的服务器名

把脚本拷到新服务器，root 执行：

```bash
chmod 700 register-web-01.sh
./register-web-01.sh --user deploy --create-user --group web
```

**不需要再传 `--name`**：脚本已经绑定 `web-01`。注册只提交 name/groups/users，
不提交 IP。需要重新注册或改策略时，重新生成一个脚本即可。

旧的手工方式仍可用共享 `server_register_token`：

```bash
sudo bash server-setup.sh \
  --server https://cca.example.com \
  --ca-fingerprint "SHA256:..." \
  --register-token "$AGENTCA_REGISTER_TOKEN" \
  --user deploy --create-user \
  --name web-01 --group web
```

生成脚本要求 `server-setup.sh` 与 `agentca.py` 同目录（当前默认
`/opt/agentca/server-setup.sh`），也可以用 `AGENTCA_SERVER_SETUP=/path/to/server-setup.sh`
指定。脚本包含注册令牌，权限是 0700，**不要提交到仓库或发到聊天/日志里**。

`servers` 清单只是目录，不是授权边界；证书能不能登录仍由服务器端 principal 决定。

### 查台账

```bash
agentca log                    # 最近 50 条
agentca log --active           # 当前仍有效的证书
agentca log --session sess-a   # 某个 session 的全部记录
agentca log --json             # 导出（包含 client_ip）
```

审计事件同时追加写入 `/var/lib/agentca/audit.log`（JSON Lines）。

服务器上查谁登录过：

```bash
grep 'ID agent:' /var/log/auth.log
# Accepted publickey for deploy ... ED25519-CERT ... ID agent:agent-a:deploy:sess-a:#12 (serial 12) ...
```

### 紧急吊销

证书本身很快过期，通常不需要吊销。需要立即作废时：

```bash
agentca revoke --session sess-a      # 或 --serial 12
# 然后把 KRL 分发到所有服务器
ansible all -b -m copy -a "src=/var/lib/agentca/revoked.krl dest=/etc/ssh/agentca/revoked.krl mode=0644"
```

sshd 每次认证都会重新读取 KRL，无需重启。

### Agent 侧清理

```bash
agent-cert status        # 查看本地证书
agent-cert clean         # 清理已过期的 session；有效证书和等待审批的 session 会保留
```

---

## 给 Agent 的 Skill

见上面的 `skills/agentca/SKILL.md`。它覆盖了申请、审批等待、使用证书和失败处理。
如果环境不支持 skill，至少把下面这段放进系统提示：

```markdown
- 不要生成永久 SSH 密钥，不要修改服务器的 authorized_keys 或 sshd 配置。
- 需要登录服务器时，用 agent-cert 申请短期证书：
  agent-cert request --session <本次任务名> --host <主机> --user deploy --reason "<要做什么>"
  只申请完成任务所需的最少主机、最短有效期；需要整组机器时才用 --group。
- 申请会等待人工审批；被拒绝就停止并向用户说明，不要换 session/主机重试。
- 拿到证书后用 agent-cert ssh --session <任务名> -- deploy@<主机> <命令>。
- 证书过期就重新申请；不要复用其他 session 的证书，不要读签发机上的 CA 私钥/台账。
```

---

## 远程访问

Agent 不在签发机上时，二选一：

- **SSH 隧道（推荐，最简单）**：`ssh -N -L 8740:127.0.0.1:8740 signer-host`，Agent 仍访问 `http://127.0.0.1:8740`。
- **HTTPS**：在 `config.toml` 里设置 `listen = "0.0.0.0:8740"`、`tls_cert`、`tls_key`，并给每个 Agent
  创建独立 token（`agentca tokens --create NAME`）。如果使用自签证书，Agent 侧设置
  `AGENT_CERT_CACERT=/path/to/ca.crt`。

---

## 运维要点

- **备份 CA 私钥**（`/var/lib/agentca/ca`）。丢了也不致命：生成新 CA，重新跑一遍 `server-setup.sh` 即可。
- **CA 轮换**：`server-setup.sh` 支持多次传入 `--ca-pubkey`，新旧 CA 可以并存。全部切换到新 CA 后，从服务器的 `/etc/ssh/agentca/ca.pub` 删掉旧的那一行。
- **不要删除服务器上的 `/etc/ssh/agentca/revoked.krl`**：sshd 配置了 `RevokedKeys` 但文件缺失时，会拒绝所有公钥登录。
- **服务器清单**：在 `config.toml` 填写 `hosts`/`groups` 后，只能申请清单内的名字，可以防止拼写错误。
- **证书权限**：默认只开放 `permit-pty`，禁止端口转发、agent 转发、X11。需要时修改 `cert_options`。
- **限制来源地址**：设置 `source_address = "10.0.0.0/8"` 后，证书只能从该网段使用。
- **反向代理/真实 IP**：默认**不信任任何** `X-Forwarded-For`（`trusted_proxies = []`）。
  Caddy/nginx 反代时，把代理的回环/内网地址显式加入 `trusted_proxies`，台账和 `watch`
  才会显示真实客户端 IP；不要把公网直连地址加进去。
- **主机证书**：见“日常使用 → 主机证书”。新服务器按流程签好 host certificate 后，Agent 的 session `known_hosts` 里只写一行 `@cert-authority * <CA 公钥>`，不要关闭 `StrictHostKeyChecking`。

---

## 开发与验证

已有基础单元测试和 GitHub Actions CI；修改后至少执行：

```bash
python -m py_compile agentca.py agent-cert
python -m unittest discover -s tests -v
bash -n server-setup.sh
```

涉及审批、证书解析、principal 或吊销逻辑的改动**必须人工做一次端到端验证**：
申请 → 手机/终端审批 → 用证书 SSH → 吊销，不能只靠语法检查。

---

## License

MIT，见 [LICENSE](LICENSE)。
