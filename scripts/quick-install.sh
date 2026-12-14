#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 022

test "$#" = 0 || { echo '用法：sh scripts/quick-install.sh' >&2; exit 2; }
test "$(id -u)" = 0 || { echo '请使用 root 或 sudo 安装。' >&2; exit 1; }
test -d /run/systemd/system && test -f /etc/debian_version || {
  echo '请在使用 systemd 的 Debian 或 Ubuntu 系统上安装。' >&2; exit 1
}

if test -L /opt/logsentry/current || test -e /opt/logsentry/maintenance; then
  echo '这台机器已接入签名更新，请使用 /update。' >&2
  exit 1
fi
work=$(mktemp -d /var/tmp/logsentry.XXXXXXXX)
builder=
cleanup() {
  rm -rf -- "$work"
  if test -n "$builder"; then userdel "$builder"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

run_apt() {
  waited=0
  while :; do
    if LC_ALL=C apt-get "$@" 2>"$work/apt.err"; then
      cat "$work/apt.err" >&2
      return 0
    else
      status=$?
    fi
    if ! grep -Eq '^E: Could not get lock /var/(lib/(apt/lists|dpkg)|cache/apt/archives)/lock(-frontend)?\. It is held by process ' "$work/apt.err"; then
      cat "$work/apt.err" >&2
      return "$status"
    fi
    if test $((waited % 60)) = 0; then
      echo "系统正在更新，已等待 ${waited} 秒。锁释放后自动继续，按 Ctrl+C 取消。"
    fi
    sleep 5
    waited=$((waited + 5))
  done
}

missing=
for pkg in ca-certificates python3 openssl qrencode build-essential cmake pkg-config libssl-dev libsystemd-dev \
           libcurl4-openssl-dev nlohmann-json3-dev zlib1g-dev libyaml-cpp-dev libsqlite3-dev libre2-dev; do
  if test "$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null)" != installed; then
    missing="$missing $pkg"
  fi
done
if test -n "$missing"; then
  export DEBIAN_FRONTEND=noninteractive
  run_apt -o Acquire::Languages=none -o Acquire::IndexTargets::deb-src::Sources::DefaultEnabled=false update
  run_apt install -y --no-install-recommends $missing
fi

mkdir "$work/src"
cd "$(dirname "$0")/.."
revision=local
if test -d .git && command -v git >/dev/null && git diff --quiet HEAD --; then
  revision=$(git rev-parse HEAD)
fi
cp -R CMakeLists.txt src include scripts prompts config systemd tests "$work/src/"

echo '正在编译并自检，请稍候…'
cd "$work"
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "lsbuild-$$"
builder="lsbuild-$$"
chgrp "$builder" .
chmod 0710 .
chmod -R a+rX,go-w src
install -d -m 0700 -o "$builder" build
runuser -u "$builder" -- cmake -S src -B build -DLOGSENTRY_BUILD_ID="$revision" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS_RELEASE="-O2 -DNDEBUG"
runuser -u "$builder" -- cmake --build build -j "${JOBS:-2}"
runuser -u "$builder" -- ctest --test-dir build --output-on-failure

fresh=yes
if test -e /etc/logsentry/config.yaml; then fresh=no; fi
sh src/scripts/install.sh "$work/build"
logsentryctl start
if test "$fresh" = yes; then
  systemctl start logsentry.service
  echo '首次审计完成，报告在 /var/log/logsentry/reports/'
  echo '需要 AI 分析？运行 logsentryctl setup ai'
fi
echo '安装完成。运行 logsentryctl status 查看状态。'
