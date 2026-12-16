#!/bin/sh
# The archive and TUF root fingerprints are supplied independently by the operator.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if test "$#" -lt 4 || test "$#" -gt 5; then
  echo "用法：sudo sh scripts/quick-install.sh 引导包 引导包SHA256 root.json 根SHA256 [stable或指定候选]" >&2
  echo "需要独立核对的引导包和签名目录，未安装，不会在本机编译。" >&2
  exit 2
fi
test "$(id -u)" = 0 && test -d /run/systemd/system || exit 1
test ! -e /opt/logsentry/maintenance || { echo '正在维护，请先检查恢复状态。' >&2; exit 1; }
test ! -L /opt/logsentry/current || { echo '已接入，请使用签名更新。' >&2; exit 1; }
umask 077
work=$(mktemp -d /var/tmp/logsentry-bootstrap.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cp -- "$1" "$work/kit.tgz"
cp -- "$3" "$work/root.json"
test "$(sha256sum < "$work/kit.tgz" | cut -d' ' -f1)" = "$2" &&
  test "$(sha256sum < "$work/root.json" | cut -d' ' -f1)" = "$4" ||
  { echo '引导包或信任根摘要不符，未安装。' >&2; exit 1; }
mkdir "$work/kit"
tar -xzf "$work/kit.tgz" -C "$work/kit" --no-same-owner
umask 022
sh "$work/kit/scripts/bootstrap-update.sh" "$work/kit/build" "$work/root.json" "$4" "${5:-stable}"
