#!/bin/sh
# Run from a separately authenticated bridge distribution, in a local maintenance window.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
test "$(id -u)" = 0
test "$#" = 4 || { echo "usage: $0 BRIDGE_BIN_DIR ROOT_JSON ROOT_SHA256 SELECTOR" >&2; exit 2; }
src=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
base=/usr/libexec/logsentry-update
trust=/etc/logsentry/update
test "$(sha256sum < "$2" | cut -d' ' -f1)" = "$3" || { echo 'wrong trust anchor' >&2; exit 1; }
for path in "$base" "$trust" /var/lib/logsentry-update /var/lib/logsentry-fetch /opt/logsentry /opt/logsentry/slots /opt/logsentry/exec.lock; do
  test ! -L "$path" || exit 1
done
test ! -e /opt/logsentry/current && test ! -L /opt/logsentry/current || exit 1
test ! -e /opt/logsentry/maintenance || exit 1
test -f /etc/logsentry/config.yaml
test -d /run/systemd/system
test -x "$1/ls-switch"
test -x "$1/logsentry-control-broker"
if test -e "$trust/root.json"; then
  cmp "$2" "$trust/root.json"
fi
getent passwd logsentry-fetch >/dev/null || useradd --system -U -M -d /var/lib/logsentry-fetch -s /usr/sbin/nologin logsentry-fetch
install -d -m 0755 "$base" "$trust" /opt/logsentry/slots
install -d -m 0700 /var/lib/logsentry-update
install -d -m 0700 -o logsentry-fetch -g logsentry-fetch /var/lib/logsentry-fetch
install -d -m 0750 -g logsentry-gateway "$trust/permits"
install -m 0644 "$2" "$trust/root.json"
install -m 0644 /dev/null /opt/logsentry/exec.lock
install -m 0755 "$1/ls-switch" "$base/"
install -m 0755 "$1/logsentry-control-broker" "$base/verify"
install -m 0755 "$src/scripts/switch.py" "$base/"
install -m 0644 "$src/scripts/entry.py" "$src/scripts/bundle.py" "$base/"
for unit in logsentry-update@.service logsentry-update-recover.service logsentry-prefetch.service logsentry-prefetch.timer; do
  install -m 0644 "$src/systemd/$unit" /etc/systemd/system/
done
systemctl daemon-reload
systemctl enable logsentry-update-recover.service
"$base/switch.py" enroll "$4"
systemctl enable --now logsentry-prefetch.timer
