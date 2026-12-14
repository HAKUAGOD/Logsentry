#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
rounds=${1:-3}
round=1
while test "$round" -le "$rounds"; do
  echo "acceptance round $round/$rounds"
  sh "$root/scripts/install.sh" "$root/build"
  systemctl stop logsentry.timer
  systemctl start logsentry.service logsentry-notify.service
  test -d /run/logsentry
  for role in logsentry-control logsentry-approval; do
    for key in telegram.token llm.key redaction.key; do
      if runuser -u "$role" -- test -r "/etc/logsentry/$key"; then
        echo "unexpected credential access: $role $key" >&2
        exit 1
      fi
    done
  done
  first=$(logsentryctl run-now)
  second=$(logsentryctl run-now)
  test "$first" != "$second"
  find /var/log/logsentry/reports -type f -name '*.json' -size +0c | grep -q .
  test -s /var/lib/logsentry/collector-state.json
  test -s /var/lib/logsentry/analysis-state.json
  if test "$round" -eq 1; then
    systemctl stop logsentry-notify.timer logsentry-notify.service
    config=/etc/logsentry/config.yaml
    redaction_before=$(sha256sum /etc/logsentry/redaction.key)
    before=$(sha256sum "$config")
    if printf 'http://example.invalid/v1\nmodel\ninvalid\n' | logsentryctl setup ai; then exit 1; fi
    test "$before" = "$(sha256sum "$config")"
    test ! -s /etc/logsentry/llm.key
    test "$redaction_before" = "$(sha256sum /etc/logsentry/redaction.key)"
    printf 'https://example.invalid/v1/\nmodel\ntest-only\n' | logsentryctl setup ai
    grep -qF 'https://example.invalid/v1/chat/completions' "$config"
    test -s /etc/logsentry/redaction.key
    test "$redaction_before" = "$(sha256sum /etc/logsentry/redaction.key)"
    before=$(sha256sum "$config")
    if printf '123456789\ninvalid\n' | logsentryctl setup telegram; then exit 1; fi
    test "$before" = "$(sha256sum "$config")"
    test ! -s /etc/logsentry/telegram.token
    printf '123456789\n123456:test-only\n' | logsentryctl setup telegram
    logsentryctl validate
    test "$(cat /etc/logsentry/llm.key)" = test-only
    test "$(cat /etc/logsentry/telegram.token)" = 123456:test-only
    if grep -q 'test-only' "$config"; then exit 1; fi
    if logsentryctl setup ai </dev/null; then exit 1; fi
  fi
  sh "$root/scripts/uninstall.sh" --purge --yes
  sh "$root/scripts/verify-uninstalled.sh" --purged
  round=$((round+1))
done
echo "all $rounds acceptance rounds passed"
