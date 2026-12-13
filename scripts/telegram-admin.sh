#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fail() { echo "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 sudo。'
dir=/etc/logsentry
cfg=$dir/config.yaml
keys=$dir/keys
tls=$dir/tls
[[ -f $cfg && ! -L $cfg && ! -L $keys && ! -L $tls ]] || fail '请先安装 LogSentry。'
work=$(mktemp -d "$dir/.manage.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

save_config() {
  logsentry validate-config "$work/config.yaml"
  chown root:logsentry-config "$work/config.yaml"
  chmod 640 "$work/config.yaml"
  mv "$work/config.yaml" "$cfg"
}

certificate() {
  openssl req -new -newkey ed25519 -nodes -subj "/CN=$1" -keyout "$work/$1.key" -out "$work/request"
  openssl x509 -req -in "$work/request" -CA "$tls/node-ca.pem" -CAkey "$keys/ca.key" \
    -days 825 -out "$work/$1.crt" -extfile "$work/extensions"
}

show_qr() {
  [[ -t 1 ]] || fail '请在私密交互终端运行 sudo logsentryctl setup qr。'
  command -v qrencode >/dev/null || fail '请先运行 sudo apt install qrencode。'
  [[ -s $keys/admin.totp && ! -L $keys/admin.totp ]] || fail '找不到网关动态码密钥。'
  local secret
  secret=$(tr -d '[:space:]=' <"$keys/admin.totp")
  [[ $secret =~ ^[A-Z2-7]+$ ]] || fail '动态码密钥格式错误。'
  echo '用验证器应用扫码。二维码等同密钥，请勿截图或转发。'
  printf 'otpauth://totp/LogSentry:admin?secret=%s&issuer=LogSentry&algorithm=SHA1&digits=6&period=30' "$secret" |
    qrencode -t ANSIUTF8 -m 4
}

case "${1:-}" in
qr)
  [[ $# == 1 ]] || fail '用法：logsentryctl setup qr'
  show_qr
  ;;
gateway)
  [[ $# == 3 && $2 =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ && $3 =~ ^[1-9][0-9]{0,17}$ ]] ||
    fail '用法：logsentryctl setup gateway 网关IPv4或域名 Telegram管理员数字ID'
  for file in "$keys"/{controller.key,controller.pub,ca.key,admin.totp} "$tls"/{gateway.key,gateway.crt,node-ca.pem}; do
    [[ ! -e $file && ! -L $file ]] || fail "已有配置，停止以免覆盖 $file"
  done
  sed "/^  gateway:$/,/^  approval:$/s/^    administrators: \[\]$/    administrators: [$3]/" "$cfg" >"$work/config.yaml"
  ! cmp -s "$cfg" "$work/config.yaml" || fail '已有管理员或自定义配置，请手动设置。'
  [[ -f $dir/telegram.token && ! -L $dir/telegram.token ]] || fail '缺少令牌文件。'
  if [[ ! -s $dir/telegram.token ]]; then
    read -rsp 'Bot Token（隐藏输入）：' token
    echo
    [[ $token =~ ^[0-9]+:[a-zA-Z0-9_-]+$ && ${#token} -le 256 ]] || fail '令牌格式错误。'
    printf '%s\n' "$token" >"$work/token"
    install -m440 -g logsentry-telegram "$work/token" "$dir/telegram.token"
  fi
  openssl req -x509 -newkey ed25519 -nodes -subj /CN=LogSentry-CA -days 3650 \
    -keyout "$keys/ca.key" -out "$tls/node-ca.pem" -addext basicConstraints=critical,CA:TRUE
  chmod 644 "$tls/node-ca.pem"
  type=DNS
  if [[ $2 =~ ^[0-9.]+$ ]]; then type=IP; fi
  printf 'subjectAltName=%s:%s\nextendedKeyUsage=serverAuth\n' "$type" "$2" >"$work/extensions"
  certificate gateway
  install -m440 -g logsentry-gateway "$work/gateway.key" "$tls/gateway.key"
  install -m644 "$work/gateway.crt" "$tls/gateway.crt"
  echo "$2" >"$keys/gateway.host"
  logsentry-control keygen "$keys/controller.key" "$keys/controller.pub"
  openssl rand 20 | base32 >"$keys/admin.totp"
  chown logsentry-approval "$keys/controller.key" "$keys/admin.totp"
  chmod 400 "$keys/controller.key" "$keys/admin.totp"
  save_config
  systemctl enable --now logsentry-approvald.service logsentry-gatewayd.service
  echo '网关已开启。重新显示动态码二维码请运行 sudo logsentryctl setup qr。'
  if [[ -t 1 ]] && command -v qrencode >/dev/null; then show_qr; fi
  ;;
add)
  [[ $# == 3 && $2 =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ && -s $keys/gateway.host ]] ||
    fail '请在网关上运行 logsentryctl setup add 机器编号 机器名'
  pub="$keys/registered-$2.pub"
  bundle="/root/logsentry-$2.tar"
  [[ ! -e $pub && ! -e $bundle ]] || fail '该编号或接入包已存在。'
  echo extendedKeyUsage=clientAuth >"$work/extensions"
  certificate node
  logsentry-control keygen "$work/node.sign" "$work/node.pub"
  cp "$tls/node-ca.pem" "$work/gateway-ca.pem"
  cp "$keys/controller.pub" "$keys/gateway.host" "$work/"
  echo "$2" >"$work/id"
  tar -C "$work" -cf "$bundle" id gateway.host gateway-ca.pem controller.pub node.sign node.pub node.crt node.key
  install -m644 "$work/node.pub" "$pub"
  fingerprint=$(openssl x509 -in "$work/node.crt" -outform DER | sha256sum)
  logsentry-control gateway-register "$dir/server-registry.json" "$2" "$3" "${fingerprint%% *}" "$pub"
  echo "接入包 $bundle 含该机私钥，请安全传到对应机器，接入成功后删除副本。"
  ;;
remove)
  [[ $# == 2 && $2 =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ ]] ||
    fail '请在网关上运行 logsentryctl setup remove 机器编号'
  logsentry-control gateway-revoke "$dir/server-registry.json" "$2"
  echo "已撤销 $2 的接入权限。请重新发送 /servers 查看列表。历史操作记录会保留。"
  ;;
join)
  [[ $# == 2 && -f $2 ]] || fail '用法：logsentryctl setup join 接入包路径'
  for file in "$keys"/{node.key,node.pub} "$tls"/{node.key,node.crt}; do
    [[ ! -e $file && ! -L $file ]] || fail "已有配置，停止以免覆盖 $file"
  done
  for item in id gateway.host gateway-ca.pem controller.pub node.sign node.pub node.crt node.key; do
    tar -xOf "$2" "$item" >"$work/$item"
    [[ -s $work/$item ]] || fail '接入包不完整。'
  done
  id=$(cat "$work/id")
  host=$(cat "$work/gateway.host")
  [[ $id =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ && $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || fail '接入包内容无效。'
  openssl verify -purpose sslclient -CAfile "$work/gateway-ca.pem" "$work/node.crt"
  [[ $(grep -c '^    server_id: managed-node-01$' "$cfg") == 2 ]] &&
    grep -qx '    gateway_url: https://gateway\.example\.invalid:8443' "$cfg" || fail '已有自定义节点配置。'
  sed -e "s/^    server_id: managed-node-01$/    server_id: $id/" \
      -e "s|^    gateway_url: .*|    gateway_url: https://$host:8443|" \
      -e "s/^instance: default$/instance: $id/" "$cfg" >"$work/config.yaml"
  for file in "$tls/gateway-ca.pem" "$keys/controller.pub"; do
    [[ ! -e $file ]] || cmp -s "$file" "$work/${file##*/}" || fail "已存在其他网关的 $file"
  done
  install -m644 "$work/gateway-ca.pem" "$work/node.crt" "$tls/"
  install -m644 "$work/controller.pub" "$work/node.pub" "$keys/"
  install -m400 "$work/node.sign" "$keys/node.key"
  install -m400 -o logsentry-control "$work/node.key" "$tls/node.key"
  save_config
  systemctl enable --now logsentry-control-broker.socket logsentry-control-agent.service
  echo "已启动 $id 的连接服务，请在私聊中发送 /servers 查看最近心跳。"
  ;;
*) fail '请指定 gateway、add、remove、join 或 qr。' ;;
esac
