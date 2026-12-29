#!/bin/sh
set -eu
purge=0
confirmed=0
dry=0
for arg in "$@"; do
  case "$arg" in
    --purge) purge=1 ;;
    --yes) confirmed=1 ;;
    --dry-run) dry=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
test "$(id -u)" -eq 0 || { echo "must run as root" >&2; exit 1; }
paths="/usr/bin/logsentry /usr/bin/logsentryctl /usr/bin/logsentry-control \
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
/run/logsentry /run/logsentry-control /run/logsentry-gateway"
if test "$purge" -eq 1; then
  paths="$paths /etc/logsentry /var/lib/logsentry /var/log/logsentry \
    /var/lib/logsentry-control /var/lib/logsentry-approval /var/lib/logsentry-gateway /var/lib/logsentry-update"
  test "$confirmed" -eq 1 || test "$dry" -eq 1 || { echo "--purge requires --yes or --dry-run" >&2; exit 2; }
fi
printf '%s\n' "$paths"
test "$dry" -eq 1 && exit 0
for timer in /etc/systemd/system/logsentry-job-*.timer; do
  test -f "$timer" || continue
  unit=$(basename "$timer" .timer)
  systemctl disable --now "$unit.timer" || true
  systemctl stop "$unit.service" || true
  rm -f -- "$timer" "/etc/systemd/system/$unit.service"
done
# A missing legacy unit can cause disable --now to skip the entire stop job.
# Stop the installed set explicitly before deleting any unit files.
set --
for unit in logsentry.timer logsentry-notify.timer logsentry-prefetch.timer \
    logsentry.service logsentry-notify.service logsentry-control-broker.socket \
    logsentry-control-broker.service logsentry-control-agent.service \
    logsentry-approvald.service logsentry-gatewayd.service logsentry-update-gate.service \
    logsentry-prefetch.service logsentry-update-recover.service \
    logsentry-bot.service logsentry-privileged.service logsentry-now.service; do
  if test -f "/etc/systemd/system/$unit"; then
    set -- "$@" "$unit"
  fi
done
if test "$#" -gt 0; then
  systemctl stop "$@"
  systemctl disable --no-reload "$@" 2>/dev/null || true
fi
for path in $paths; do
  case "$path" in
    /usr/bin/logsentry|/usr/bin/logsentryctl|/usr/bin/logsentry-control|\
    /usr/bin/logsentry-gatewayd|/usr/bin/logsentry-approvald|/usr/bin/logsentry-control-agent|\
    /usr/bin/logsentry-control-broker|/usr/libexec/logsentry-tg-controller|\
    /usr/libexec/logsentry-update|\
    /etc/systemd/system/logsentry-update@.service|\
    /etc/systemd/system/logsentry-update-gate.service|\
    /etc/systemd/system/sysinit.target.wants/logsentry-update-gate.service|\
    /etc/systemd/system/logsentry-update-recover.service|\
    /etc/systemd/system/logsentry-prefetch.service|\
    /etc/systemd/system/logsentry-prefetch.timer|\
    /etc/systemd/system/multi-user.target.wants/logsentry-update-recover.service|\
    /etc/systemd/system/timers.target.wants/logsentry-prefetch.timer|\
    /var/lib/logsentry-fetch|\
    /usr/share/logsentry|/opt/logsentry|/opt/logsentry/admin|\
    /etc/systemd/system/logsentry.service|/etc/systemd/system/logsentry.timer|\
    /etc/systemd/system/logsentry.timer.d|\
    /etc/systemd/system/logsentry-notify.service|\
    /etc/systemd/system/logsentry-notify.timer|/etc/systemd/system/logsentry-bot.service|\
    /etc/systemd/system/logsentry-privileged.service|/etc/systemd/system/logsentry-now.service|\
    /etc/systemd/system/logsentry-control-broker.service|\
    /etc/systemd/system/logsentry-control-broker.socket|\
    /etc/systemd/system/logsentry-control-agent.service|\
    /etc/systemd/system/logsentry-approvald.service|\
    /etc/systemd/system/logsentry-gatewayd.service|\
    /etc/tmpfiles.d/logsentry-control.conf|\
    /etc/systemd/system/timers.target.wants/logsentry.timer|\
    /etc/systemd/system/timers.target.wants/logsentry-notify.timer|\
    /run/logsentry|/run/logsentry-control|/run/logsentry-gateway|\
    /etc/logsentry|/var/lib/logsentry|/var/log/logsentry|/var/lib/logsentry-control|/var/lib/logsentry-approval|/var/lib/logsentry-gateway|/var/lib/logsentry-update) rm -rf -- "$path" ;;
    *) echo "refusing unexpected path" >&2; exit 1 ;;
  esac
done
systemctl daemon-reload
if test "$purge" -eq 1; then
  if getent passwd logsentry >/dev/null; then
    userdel logsentry || { echo "failed to remove logsentry user; inspect running processes" >&2; exit 1; }
  fi
  if getent group logsentry >/dev/null; then
    groupdel logsentry || { echo "failed to remove logsentry group" >&2; exit 1; }
  fi
  # Gateway belongs to approval and control, and approval belongs to control.
  for account in logsentry-gateway logsentry-approval logsentry-control logsentry-fetch; do
    if getent passwd "$account" >/dev/null; then
      userdel "$account" || { echo "failed to remove $account user" >&2; exit 1; }
    fi
  done
  for group in logsentry-control logsentry-approval logsentry-gateway logsentry-config logsentry-telegram logsentry-fetch; do
    if getent group "$group" >/dev/null; then
      groupdel "$group" || { echo "failed to remove $group group" >&2; exit 1; }
    fi
  done
  echo "已卸载 LogSentry，已清除配置、数据和服务账户。"
fi
