#!/bin/sh
set -eu
failed=0
purged=0
test "${1:-}" = "--purged" && purged=1
for path in \
  /usr/bin/logsentry /usr/bin/logsentryctl /usr/bin/logsentry-control \
  /usr/bin/logsentry-gatewayd /usr/bin/logsentry-approvald /usr/bin/logsentry-control-agent \
  /usr/bin/logsentry-control-broker /usr/libexec/logsentry-tg-controller \
  /usr/libexec/logsentry-update \
  /etc/systemd/system/logsentry-update@.service \
  /etc/systemd/system/logsentry-update-gate.service \
  /etc/systemd/system/sysinit.target.wants/logsentry-update-gate.service \
  /etc/systemd/system/logsentry-update-recover.service \
  /etc/systemd/system/logsentry-prefetch.service \
  /etc/systemd/system/logsentry-prefetch.timer \
  /etc/systemd/system/multi-user.target.wants/logsentry-update-recover.service \
  /etc/systemd/system/timers.target.wants/logsentry-prefetch.timer \
  /var/lib/logsentry-fetch \
  /usr/share/logsentry /opt/logsentry /opt/logsentry/admin \
  /etc/systemd/system/logsentry.service /etc/systemd/system/logsentry.timer \
  /etc/systemd/system/logsentry.timer.d \
  /etc/systemd/system/logsentry-notify.service \
  /etc/systemd/system/logsentry-notify.timer /etc/systemd/system/logsentry-bot.service \
  /etc/systemd/system/logsentry-privileged.service /etc/systemd/system/logsentry-now.service \
  /etc/systemd/system/logsentry-control-broker.service \
  /etc/systemd/system/logsentry-control-broker.socket \
  /etc/systemd/system/logsentry-control-agent.service \
  /etc/systemd/system/logsentry-approvald.service \
  /etc/systemd/system/logsentry-gatewayd.service \
  /etc/tmpfiles.d/logsentry-control.conf \
  /etc/systemd/system/timers.target.wants/logsentry.timer \
  /etc/systemd/system/timers.target.wants/logsentry-notify.timer \
  /run/logsentry /run/logsentry-control /run/logsentry-gateway; do
  if test -e "$path" || test -L "$path"; then echo "residue: $path"; failed=1; fi
done
if test "$purged" -eq 1; then
  for path in /etc/logsentry /var/lib/logsentry /var/log/logsentry \
              /var/lib/logsentry-control /var/lib/logsentry-approval /var/lib/logsentry-gateway /var/lib/logsentry-update; do
    if test -e "$path" || test -L "$path"; then echo "residue: $path"; failed=1; fi
  done
  if getent passwd logsentry >/dev/null; then echo "residue: user logsentry"; failed=1; fi
  if getent group logsentry >/dev/null; then echo "residue: group logsentry"; failed=1; fi
  for account in logsentry-control logsentry-approval logsentry-gateway logsentry-fetch; do
    if getent passwd "$account" >/dev/null; then echo "residue: user $account"; failed=1; fi
  done
  for group in logsentry-control logsentry-approval logsentry-gateway logsentry-config logsentry-telegram logsentry-fetch; do
    if getent group "$group" >/dev/null; then echo "residue: group $group"; failed=1; fi
  done
fi
exit "$failed"
