#!/usr/bin/env bash
# server-setup.sh —— 让一台服务器信任 agentca 签发的证书（幂等，可重复执行）。
#
# 用法（root 执行）:
#   ./server-setup.sh --server https://cca.example.com --user deploy [选项]
#   ./server-setup.sh --ca-pubkey "ssh-ed25519 AAAA... agentca" --user deploy [选项]
#
# 选项:
#   --server URL          从签发服务拉取 CA 公钥（GET <URL>/v1/ca）
#   --ca-fingerprint FP   使用 --server 取 CA 时必须提供的 SHA256 指纹
#   --ca-pubkey KEY       CA 公钥内容（agentca ca-pubkey 的输出）
#   --ca-pubkey-file F    或者从文件读取 CA 公钥
#   --user USER           允许 Agent 用证书登录的系统用户，可多次指定
#   --name NAME           本机在证书里的名字，默认取 hostname -s（转小写）
#   --group G             本机所属分组，可多次指定，例如 --group web --group prod
#   --register-token T    把 name/groups/users 登记到签发机的 servers 清单（不含 IP）
#                         也可用环境变量 AGENTCA_REGISTER_TOKEN
#   --create-user         用户不存在时自动创建（无密码，只能用证书或密钥登录）
#   --no-reload           只写配置，不重载 sshd
#
# --server 单独使用时从网络取 CA；与 --ca-pubkey/--ca-pubkey-file 同用时，
# CA 只采信显式传入的公钥，--server 仅用于登记 servers 清单。
# 轮换 CA 时用 --ca-pubkey 传入多把。
# 执行后：
#   /etc/ssh/agentca/ca.pub                 信任的 CA 公钥（可放多行，便于轮换）
#   /etc/ssh/agentca/principals/<user>      该用户接受的 principal：host-<name>、group-<g>
#   /etc/ssh/agentca/revoked.krl            吊销列表（必须存在，否则 sshd 会拒绝所有公钥登录）
#   /etc/ssh/sshd_config.d/50-agentca.conf  sshd 配置
# 主要影响证书登录；会向 sshd_config 插入 Include，可能启用其他 drop-in。
set -euo pipefail

CA_KEYS=()
USERS=()
GROUPS_=()
SERVER=""
CA_FINGERPRINT=""
REGISTER_TOKEN="${AGENTCA_REGISTER_TOKEN:-}"
NAME=""
CREATE_USER=0
RELOAD=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server)         SERVER="${2%/}"; shift 2 ;;
    --ca-fingerprint) CA_FINGERPRINT="$2"; shift 2 ;;
    --ca-pubkey)      CA_KEYS+=("$2"); shift 2 ;;
    --ca-pubkey-file)
      while IFS= read -r ca_line; do
        [[ -n "$ca_line" ]] && CA_KEYS+=("$ca_line")
      done < "$2"
      shift 2
      ;;
    --user)           USERS+=("$2"); shift 2 ;;
    --name)           NAME="$2"; shift 2 ;;
    --group)          GROUPS_+=("$2"); shift 2 ;;
    --register-token) REGISTER_TOKEN="$2"; shift 2 ;;
    --create-user)    CREATE_USER=1; shift ;;
    --no-reload)      RELOAD=0; shift ;;
    -h|--help)        sed -n '2,29p' "$0"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "请用 root 执行" >&2; exit 1; }
if [[ -n "$SERVER" && ${#CA_KEYS[@]} -eq 0 ]]; then
  [[ -n "$CA_FINGERPRINT" ]] || {
    echo "使用 --server 取 CA 时必须提供 --ca-fingerprint（agentca ca-pubkey --fingerprint）" >&2
    exit 2
  }
  [[ "$CA_FINGERPRINT" =~ ^SHA256:[A-Za-z0-9+/=]+$ ]] || {
    echo "--ca-fingerprint 格式应为 SHA256:..." >&2; exit 2
  }
  [[ "$SERVER" =~ ^https?://[^[:space:]]+$ ]] || {
    echo "--server 必须是 http:// 或 https:// URL" >&2; exit 2;
  }
  [[ "$SERVER" == https://* ]] || {
    echo "警告: --server 使用明文 HTTP；生产环境请用 HTTPS 或显式 --ca-pubkey" >&2;
  }
  ca_url="$SERVER/v1/ca"
  if command -v curl >/dev/null 2>&1; then
    fetched_ca="$(curl -fsS --max-time 15 "$ca_url")" || {
      echo "从 $ca_url 拉取 CA 公钥失败" >&2; exit 2;
    }
  elif command -v wget >/dev/null 2>&1; then
    fetched_ca="$(wget -q -T 15 -O - "$ca_url")" || {
      echo "从 $ca_url 拉取 CA 公钥失败" >&2; exit 2;
    }
  else
    echo "缺少 curl 或 wget，无法使用 --server；请改用 --ca-pubkey" >&2
    exit 2
  fi
  [[ -n "$fetched_ca" ]] || { echo "CA 公钥为空: $ca_url" >&2; exit 2; }
  ca_tmp="$(mktemp)"
  trap 'rm -f "$ca_tmp"' EXIT
  printf '%s\n' "$fetched_ca" > "$ca_tmp"
  actual_fp="$(ssh-keygen -lf "$ca_tmp" | awk '{print $2}')"
  if [[ "$actual_fp" != "$CA_FINGERPRINT" ]]; then
    echo "CA 指纹不匹配: 期望 $CA_FINGERPRINT，实际 $actual_fp" >&2
    exit 2
  fi
  rm -f "$ca_tmp"
  trap - EXIT
  CA_KEYS=("$fetched_ca")
fi
if [[ -n "$SERVER" && ${#CA_KEYS[@]} -gt 0 ]]; then
  [[ "$SERVER" =~ ^https?://[^[:space:]]+$ ]] || {
    echo "--server 必须是 http:// 或 https:// URL" >&2; exit 2;
  }
  [[ "$SERVER" == https://* ]] || {
    echo "警告: --server 使用明文 HTTP；注册令牌会经网络传输" >&2;
  }
fi
[[ ${#CA_KEYS[@]} -gt 0 ]] || {
  echo "缺少 --server、--ca-pubkey 或 --ca-pubkey-file" >&2; exit 2;
}
[[ ${#USERS[@]} -gt 0 ]] || { echo "缺少 --user" >&2; exit 2; }

NAME="${NAME:-$(hostname -s)}"
NAME="$(echo "$NAME" | tr '[:upper:]' '[:lower:]')"
NAME_RE='^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$'
[[ "$NAME" =~ $NAME_RE ]] || { echo "主机名不合法: $NAME（用 --name 指定）" >&2; exit 2; }
for i in "${!GROUPS_[@]}"; do
  g="$(printf '%s' "${GROUPS_[$i]}" | tr '[:upper:]' '[:lower:]')"
  [[ "$g" =~ $NAME_RE ]] || { echo "分组名不合法: $g" >&2; exit 2; }
  GROUPS_[$i]="$g"
done
USER_RE='^[A-Za-z_][A-Za-z0-9._-]{0,31}$'
for u in "${USERS[@]}"; do
  [[ "$u" =~ $USER_RE ]] || { echo "用户名不合法: $u" >&2; exit 2; }
done
if [[ -n "$REGISTER_TOKEN" ]]; then
  [[ "$REGISTER_TOKEN" =~ ^[A-Za-z0-9._~+/=-]+$ ]] || {
    echo "注册令牌格式不合法" >&2; exit 2;
  }
fi

json_array() {
  local first=1 x
  printf '['
  for x in "$@"; do
    if [[ $first -eq 1 ]]; then
      first=0
    else
      printf ','
    fi
    printf '"%s"' "$x"
  done
  printf ']'
}

SSHD="$(command -v sshd || echo /usr/sbin/sshd)"
DIR=/etc/ssh/agentca
CONF_D=/etc/ssh/sshd_config.d
DROPIN=$CONF_D/50-agentca.conf
BACKUP=$(mktemp -d)
trap 'rm -rf "$BACKUP"' EXIT

install -d -m 0755 "$DIR" "$DIR/principals" "$CONF_D"
[[ -f $DROPIN ]] && cp -a "$DROPIN" "$BACKUP/"
[[ -f /etc/ssh/sshd_config ]] && cp -a /etc/ssh/sshd_config "$BACKUP/"

# 1. CA 公钥（追加去重，支持新旧 CA 并存以便轮换）
touch "$DIR/ca.pub"
for k in "${CA_KEYS[@]}"; do
  k="$(echo "$k" | tr -d '\r' | head -n1)"
  ssh-keygen -l -f <(echo "$k") >/dev/null 2>&1 || { echo "CA 公钥无法解析: $k" >&2; exit 2; }
  keybody="$(echo "$k" | awk '{print $1" "$2}')"
  grep -qF "$keybody" "$DIR/ca.pub" || echo "$k" >> "$DIR/ca.pub"
done
chmod 0644 "$DIR/ca.pub"

# 2. 吊销列表：不存在时创建空 KRL。失败就停，绝不能留下 0 字节文件让 sshd 拒绝所有证书。
if [[ ! -s "$DIR/revoked.krl" ]]; then
  tmp_krl="$DIR/revoked.krl.tmp.$$"
  rm -f "$tmp_krl"
  if ! ssh-keygen -q -k -f "$tmp_krl" -s "$DIR/ca.pub" /dev/null; then
    rm -f "$tmp_krl"
    echo "无法生成空 KRL（检查 $DIR/ca.pub 和 ssh-keygen）" >&2
    exit 1
  fi
  chmod 0644 "$tmp_krl"
  mv -f "$tmp_krl" "$DIR/revoked.krl"
fi
chmod 0644 "$DIR/revoked.krl"

# 3. 每个用户的 principals 文件
for u in "${USERS[@]}"; do
  if ! id "$u" >/dev/null 2>&1; then
    if [[ $CREATE_USER -eq 1 ]]; then
      useradd -m -s /bin/bash "$u"
      usermod -p '*' "$u"   # 无密码但不锁定，sshd 才允许公钥/证书登录
      echo "已创建用户 $u"
    else
      echo "用户 $u 不存在（加 --create-user 自动创建）" >&2; exit 2
    fi
  fi
  f="$DIR/principals/$u"
  tmp="$f.tmp.$$"
  # host-*/group-* 是本脚本管理的行：每次按当前 --name/--group/--user 重写，
  # 写成 host-<name>:<user>；旧分组/旧名字/旧 principal 格式不会残留。
  # 非 host-/group- 行（例如注释）保留。
  {
    if [[ -f $f ]]; then
      grep -vE '^(host|group)-' "$f" || true
    fi
    printf 'host-%s:%s\n' "$NAME" "$u"
    for g in "${GROUPS_[@]+"${GROUPS_[@]}"}"; do
      printf 'group-%s:%s\n' "$g" "$u"
    done
  } | awk 'NF && !seen[$0]++' > "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$f"
  echo "用户 $u 接受: $(paste -sd' ' "$f")"
done

# 4. 主机证书：放在 /etc/ssh/ssh_host_*_key-cert.pub 的 host certificate 会被启用
HOST_CERTS=()
for cert in /etc/ssh/ssh_host_*_key-cert.pub; do
  [[ -f $cert ]] || continue
  if ! ssh-keygen -L -f "$cert" 2>/dev/null | grep -q 'host certificate'; then
    echo "不是 host certificate: $cert" >&2
    exit 2
  fi
  HOST_CERTS+=("$cert")
done

# 5. sshd 配置
cat > "$DROPIN" <<EOF
# 由 agentca server-setup.sh 生成
TrustedUserCAKeys $DIR/ca.pub
AuthorizedPrincipalsFile $DIR/principals/%u
RevokedKeys $DIR/revoked.krl
EOF
for cert in "${HOST_CERTS[@]+"${HOST_CERTS[@]}"}"; do
  chmod 0644 "$cert"
  echo "HostCertificate $cert" >> "$DROPIN"
done
chmod 0644 "$DROPIN"

# 部分系统的 sshd_config 没有 Include sshd_config.d，补上（放在文件开头，确保优先生效）
if ! grep -qE '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
  sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  echo "已在 /etc/ssh/sshd_config 开头加入 Include sshd_config.d"
fi

# 检查是否有其他配置抢先设置了同名选项（sshd 以第一次出现的值为准）
eff="$("$SSHD" -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || true)"
if [[ -n "$eff" ]] && ! echo "$eff" | grep -qi "^trustedusercakeys $DIR/ca.pub"; then
  echo "警告: 生效的 TrustedUserCAKeys 不是 $DIR/ca.pub，可能被其他配置覆盖，请检查:" >&2
  echo "$eff" | grep -iE '^(trustedusercakeys|authorizedprincipalsfile|revokedkeys)' >&2 || true
fi

# 6. 校验并重载；校验失败则回滚
if ! "$SSHD" -t; then
  echo "sshd 配置校验失败，正在回滚" >&2
  rm -f "$DROPIN"
  [[ -f $BACKUP/50-agentca.conf ]] && cp -a "$BACKUP/50-agentca.conf" "$DROPIN"
  [[ -f $BACKUP/sshd_config ]] && cp -a "$BACKUP/sshd_config" /etc/ssh/sshd_config
  exit 1
fi

if [[ $RELOAD -eq 1 ]]; then
  if command -v systemctl >/dev/null && systemctl is-active --quiet ssh 2>/dev/null; then
    systemctl reload ssh
  elif command -v systemctl >/dev/null && systemctl is-active --quiet sshd 2>/dev/null; then
    systemctl reload sshd
  elif pgrep -x sshd >/dev/null; then
    pkill -HUP -o -x sshd
  else
    echo "未检测到运行中的 sshd，请手动启动或重载" >&2
  fi
fi

echo "完成：本机证书名 host-$NAME${GROUPS_[@]+，分组 ${GROUPS_[*]}}"
echo
echo "已启用的主机证书: ${#HOST_CERTS[@]} 个"
echo "本机 host 公钥（给 agentca host-cert；客户端连哪个名字/IP 就签哪个）:"
unsigned=0
for key in /etc/ssh/ssh_host_*_key.pub; do
  [[ -f $key ]] || continue
  cert="${key%.pub}-cert.pub"
  if [[ -f $cert ]]; then
    echo "  $key  （已有证书）"
    continue
  fi
  unsigned=1
  echo "  $key"
  sed 's/^/    /' "$key"
done
if [[ $unsigned -eq 1 ]]; then
  echo
  echo "在签发机上对每个未签的 key 执行一次，例如:"
  echo "  agentca host-cert --name $NAME --pubkey-file <host_key.pub> --out <host_key-cert.pub>"
  echo "把生成的 *-cert.pub 放回 /etc/ssh/ 对应位置，然后重跑本脚本。"
  echo "客户端如果用 FQDN/IP 连接，host-cert 要同时加上对应的 --name。"
else
  echo "  （全部 host key 已有证书）"
fi

# 7. 可选：把 name/groups/users 登记进签发机的 servers 清单（不发送 IP）
if [[ -n "$REGISTER_TOKEN" ]]; then
  if [[ -z "$SERVER" ]]; then
    echo "警告: 提供了 --register-token 但没有 --server，未登记 servers 清单" >&2
  else
    if [[ ${#GROUPS_[@]} -gt 0 ]]; then
      groups_json="$(json_array "${GROUPS_[@]}")"
    else
      groups_json='[]'
    fi
    if [[ ${#USERS[@]} -gt 0 ]]; then
      users_json="$(json_array "${USERS[@]}")"
    else
      users_json='[]'
    fi
    payload="{\"name\":\"$NAME\",\"groups\":$groups_json,\"users\":$users_json}"
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS --max-time 15 -X POST \
        -H "Authorization: Bearer $REGISTER_TOKEN" \
        -H "Content-Type: application/json" \
        -d "$payload" "$SERVER/v1/servers/register" >/dev/null; then
        echo "已登记 servers 清单: $NAME"
      else
        echo "警告: servers 清单登记失败；sshd 配置已完成，可稍后重跑本脚本" >&2
      fi
    elif command -v wget >/dev/null 2>&1; then
      if wget -q -T 15 -O /dev/null \
        --header="Authorization: Bearer $REGISTER_TOKEN" \
        --header="Content-Type: application/json" \
        --post-data="$payload" "$SERVER/v1/servers/register"; then
        echo "已登记 servers 清单: $NAME"
      else
        echo "警告: servers 清单登记失败；sshd 配置已完成，可稍后重跑本脚本" >&2
      fi
    else
      echo "警告: 缺少 curl/wget，无法登记 servers 清单" >&2
    fi
  fi
fi
