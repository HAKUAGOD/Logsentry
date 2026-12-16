#!/bin/sh
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
hash -r 2>/dev/null || true

refuse_symlink() {
  test ! -L "$1" || { echo "refusing symlink at fixed path: $1" >&2; exit 1; }
}

require_root_environment() {
  test "$(id -u)" -eq 0 || {
    echo "must run as root: use 'sudo sh scripts/install.sh' or switch with 'su -'" >&2
    exit 1
  }
  test -d /run/systemd/system || {
    echo "systemd is not running; LogSentry services cannot be installed" >&2
    exit 1
  }
for required in install chown chmod getent groupadd useradd usermod gpasswd systemctl systemd-tmpfiles; do
    command -v "$required" >/dev/null 2>&1 || {
      echo "required command not found after PATH normalization: $required" >&2
      exit 1
    }
  done
}

build_dir=${1:-build}
mode=${2:-source}
case "$mode" in
  fresh) test ! -e /etc/logsentry/config.yaml && test ! -e /usr/bin/logsentry || exit 1 ;;
  restore) test -f /etc/logsentry/config.yaml && test -f /var/lib/logsentry-update/state.sqlite3 || exit 1 ;;
  source) ;;
  *) exit 2 ;;
esac
require_root_environment
if test -e /opt/logsentry/current || test -L /opt/logsentry/current || test -e /opt/logsentry/maintenance; then
  echo "bundle installation detected; use the signed updater" >&2
  exit 1
fi
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
case "$build_dir" in
  /*) build_path=$build_dir ;;
  *) build_path=$root/$build_dir ;;
esac
test ! -L "$build_path/logsentry" || {
  echo "release binary must not be a symlink: $build_path/logsentry" >&2
  exit 1
}
test -x "$build_path/logsentry" || {
  echo "release binary is missing: $build_path/logsentry" >&2
  echo "build and test it as an unprivileged user first, then rerun the installer" >&2
  exit 1
}
if test -e "$build_path/logsentry_tg_controller" || test -L "$build_path/logsentry_tg_controller"; then
  echo "refusing to install the removed Telegram root controller" >&2
  exit 1
fi

# Retire the unsafe controller left by pre-2.0 installations. These are
# fixed, product-owned paths; no user-controlled path is passed to rm.
systemctl disable --now logsentry-bot.service logsentry-privileged.service logsentry-now.service 2>/dev/null || true
rm -f -- /etc/systemd/system/logsentry-bot.service \
  /etc/systemd/system/logsentry-privileged.service \
  /etc/systemd/system/logsentry-now.service \
  /usr/libexec/logsentry-tg-controller

for fixed in /etc/logsentry /etc/logsentry/config.yaml /etc/logsentry/prompts \
             /var/lib/logsentry /var/log/logsentry /run/logsentry; do
  refuse_symlink "$fixed"
done
test ! -e /etc/logsentry/config.yaml || test -f /etc/logsentry/config.yaml || {
  echo 'configuration path must be a regular file' >&2
  exit 1
}

install -o root -g root -m 0755 "$build_path/logsentry" /usr/bin/logsentry
for control_binary in logsentry-control logsentry-gatewayd logsentry-approvald \
                     logsentry-control-agent logsentry-control-broker; do
  test ! -L "$build_path/$control_binary" || {
    echo "control binary must not be a symlink: $build_path/$control_binary" >&2
    exit 1
  }
  test -x "$build_path/$control_binary" || {
    echo "control binary is missing: $build_path/$control_binary" >&2
    exit 1
  }
  install -o root -g root -m 0755 "$build_path/$control_binary" "/usr/bin/$control_binary"
done
admin="$root/scripts"
ctl="$root/scripts/logsentryctl"
if test "$mode" != source; then
  admin="$build_path/../admin"
  ctl="$build_path/logsentryctl"
fi
install -o root -g root -m 0755 "$ctl" /usr/bin/logsentryctl
if test "$mode" = source; then
  version=$(sed -n 's/^project(logsentry VERSION \([0-9.]*\) LANGUAGES CXX)$/\1/p' "$root/CMakeLists.txt")
else
  version=$3
fi
test -n "$version" && test "$(/usr/bin/logsentry version 2>/dev/null)" = "logsentry $version" || {
  echo 'installed binary version mismatch; rebuild from the current source tree' >&2
  exit 1
}
if test "$mode" != restore; then
getent group logsentry >/dev/null || groupadd --system logsentry
getent passwd logsentry >/dev/null || useradd --system --gid logsentry --home-dir /var/lib/logsentry --shell /usr/sbin/nologin logsentry
usermod -a -G systemd-journal,adm logsentry
getent group logsentry-control >/dev/null || groupadd --system logsentry-control
getent passwd logsentry-control >/dev/null || useradd --system --gid logsentry-control --home-dir /var/lib/logsentry-control --shell /usr/sbin/nologin logsentry-control
getent group logsentry-approval >/dev/null || groupadd --system logsentry-approval
getent passwd logsentry-approval >/dev/null || useradd --system --gid logsentry-approval --home-dir /var/lib/logsentry-approval --shell /usr/sbin/nologin logsentry-approval
getent group logsentry-gateway >/dev/null || groupadd --system logsentry-gateway
getent passwd logsentry-gateway >/dev/null || useradd --system --gid logsentry-gateway --home-dir /var/lib/logsentry-gateway --shell /usr/sbin/nologin logsentry-gateway
# usermod accepts exactly one LOGIN. Add each service account separately so
# Debian does not interpret the second account as an unexpected argument.
for account in logsentry-approval logsentry-gateway; do
  usermod -a -G logsentry-control "$account"
done
usermod -a -G logsentry-approval logsentry-gateway
getent group logsentry-config >/dev/null || groupadd --system logsentry-config
getent group logsentry-telegram >/dev/null || groupadd --system logsentry-telegram
usermod -a -G logsentry-telegram logsentry-gateway
usermod -a -G logsentry-config,logsentry-telegram logsentry
for account in logsentry-control logsentry-approval logsentry-gateway; do
  usermod -a -G logsentry-config "$account"
  # Remove the legacy grant that also exposed audit credentials and reports.
  if id -nG "$account" | tr ' ' '\n' | grep -qx logsentry; then
    gpasswd -d "$account" logsentry
  fi
done
refuse_symlink /etc/systemd/system/logsentry.timer.d
install -d -o root -g root -m 0755 /etc/systemd/system/logsentry.timer.d
install -d -o logsentry -g logsentry -m 0750 /var/lib/logsentry /var/lib/logsentry/spool /var/log/logsentry /var/log/logsentry/reports /run/logsentry
install -d -o root -g root -m 0700 /var/lib/logsentry-control
install -d -o logsentry-approval -g logsentry-approval -m 0700 /var/lib/logsentry-approval
install -d -o root -g logsentry-control -m 1770 /run/logsentry-control
install -d -o logsentry-gateway -g logsentry-gateway -m 0750 /var/lib/logsentry-gateway /run/logsentry-gateway
install -d -o root -g root -m 0751 /etc/logsentry
install -d -o root -g logsentry-control -m 0750 /etc/logsentry/keys /etc/logsentry/tls
install -d -o root -g logsentry -m 0750 /etc/logsentry/prompts
chown root:root /etc/logsentry
chmod 0751 /etc/logsentry
install -d -o root -g root -m 0755 /usr/share/logsentry /usr/share/logsentry/prompts
refuse_symlink /etc/tmpfiles.d
install -d -o root -g root -m 0755 /etc/tmpfiles.d
if ! test -e /etc/logsentry/config.yaml; then
  /usr/bin/logsentry migrate-config "$root/config/default.yaml" /etc/logsentry/config.yaml
fi
refuse_symlink /etc/logsentry/server-registry.json
if ! test -e /etc/logsentry/server-registry.json; then
  install -o root -g logsentry-gateway -m 0640 "$root/config/server-registry.json" /etc/logsentry/server-registry.json
else
  chown root:logsentry-gateway /etc/logsentry/server-registry.json
  chmod 0640 /etc/logsentry/server-registry.json
fi

# Migrate inline secrets and add the unified control section after the new
# binary is in place. The old file is backed up before replacement; a parse
# or validation failure leaves it untouched and stops the installation.
needs_config_migration=0
if grep -Eq '(^|[[:space:]])(api_key|hmac_key|token|bot_token|bot_control|privileged_file):' \
           /etc/logsentry/config.yaml; then
  needs_config_migration=1
fi
if ! grep -Eq '^control:[[:space:]]*$' /etc/logsentry/config.yaml; then
  needs_config_migration=1
fi
if test "$needs_config_migration" -eq 1; then
  backup_dir=/etc/logsentry/migration-backups
  install -d -o root -g root -m 0700 "$backup_dir"
  backup="$backup_dir/config-$(date -u +%Y%m%dT%H%M%SZ).yaml"
  install -o root -g root -m 0600 /etc/logsentry/config.yaml "$backup"
  migrated=$(mktemp /etc/logsentry/.config.migrated.XXXXXX)
  if ! /usr/bin/logsentry migrate-config /etc/logsentry/config.yaml "$migrated"; then
    rm -f -- "$migrated"
    echo "configuration migration failed; original preserved at $backup" >&2
    exit 1
  fi
  chown root:logsentry-config "$migrated"
  chmod 0640 "$migrated"
  mv -f -- "$migrated" /etc/logsentry/config.yaml
  echo "migrated unified configuration; backup: $backup"
fi
# The Python virtual environment is a fixed product-owned path from the
# pre-2.0 installer.  Remove it only after the new binary and configuration
# have been installed successfully so it cannot remain on PATH by accident.
if test -d /opt/logsentry/venv && test ! -L /opt/logsentry/venv; then
  rm -rf -- /opt/logsentry/venv
fi
chown root:logsentry-config /etc/logsentry/config.yaml
chmod 0640 /etc/logsentry/config.yaml
for credential in llm.key redaction.key telegram.token; do
  refuse_symlink "/etc/logsentry/$credential"
  test ! -e "/etc/logsentry/$credential" || test -f "/etc/logsentry/$credential" || {
    echo "credential path must be a regular file: /etc/logsentry/$credential" >&2
    exit 1
  }
  test -e "/etc/logsentry/$credential" || install -o root -g logsentry -m 0440 /dev/null "/etc/logsentry/$credential"
  credential_group=logsentry
  if test "$credential" = telegram.token; then credential_group=logsentry-telegram; fi
  chown root:"$credential_group" "/etc/logsentry/$credential"
  chmod 0440 "/etc/logsentry/$credential"
done
/usr/bin/logsentryctl init-redaction
for migrated_credential in /etc/logsentry/telegram-*.token; do
  test -e "$migrated_credential" || continue
  test ! -L "$migrated_credential" || { echo "credential path must not be a symlink: $migrated_credential" >&2; exit 1; }
  test -f "$migrated_credential" || { echo "credential path must be a regular file: $migrated_credential" >&2; exit 1; }
  chown root:logsentry "$migrated_credential"
  chmod 0440 "$migrated_credential"
done
for p in "$root"/prompts/*.md; do
  name=$(basename "$p")
  refuse_symlink "/etc/logsentry/prompts/$name"
  current="/etc/logsentry/prompts/$name"
  previous="/usr/share/logsentry/prompts/$name"
  if ! test -e "$current" || { test -f "$current" && test -f "$previous" && cmp -s "$current" "$previous"; }; then
    install -o root -g logsentry -m 0640 "$p" "$current"
  fi
  install -o root -g root -m 0644 "$p" "/usr/share/logsentry/prompts/$name"
done
else
  getent passwd logsentry >/dev/null
  install -d -o root -g root -m 0755 /usr/share/logsentry /etc/systemd/system/logsentry.timer.d
  install -d -o root -g logsentry-control -m 1770 /run/logsentry-control
  install -d -o logsentry-gateway -g logsentry-gateway -m 0750 /run/logsentry-gateway
  install -d -o logsentry -g logsentry -m 0750 /run/logsentry
fi
for unit in logsentry.service logsentry.timer logsentry-notify.service logsentry-notify.timer \
            logsentry-control-broker.service logsentry-control-broker.socket \
            logsentry-control-agent.service logsentry-approvald.service logsentry-gatewayd.service; do
  refuse_symlink "/etc/systemd/system/$unit"
  test ! -e "/etc/systemd/system/$unit" || test -f "/etc/systemd/system/$unit" || {
    echo "systemd unit path must be a regular file: /etc/systemd/system/$unit" >&2
    exit 1
  }
done
refuse_symlink /etc/tmpfiles.d/logsentry-control.conf
test ! -e /etc/tmpfiles.d/logsentry-control.conf || test -f /etc/tmpfiles.d/logsentry-control.conf || {
  echo "tmpfiles configuration path must be a regular file" >&2
  exit 1
}
install -m 0644 "$root/systemd/logsentry.service" /etc/systemd/system/logsentry.service
install -m 0644 "$root/systemd/logsentry.timer" /etc/systemd/system/logsentry.timer
install -m 0644 "$root/systemd/logsentry-notify.service" /etc/systemd/system/logsentry-notify.service
install -m 0644 "$root/systemd/logsentry-notify.timer" /etc/systemd/system/logsentry-notify.timer
install -m 0644 "$root/systemd/logsentry-control-broker.service" /etc/systemd/system/logsentry-control-broker.service
install -m 0644 "$root/systemd/logsentry-control-broker.socket" /etc/systemd/system/logsentry-control-broker.socket
install -m 0644 "$root/systemd/logsentry-control-agent.service" /etc/systemd/system/logsentry-control-agent.service
install -m 0644 "$root/systemd/logsentry-approvald.service" /etc/systemd/system/logsentry-approvald.service
install -m 0644 "$root/systemd/logsentry-gatewayd.service" /etc/systemd/system/logsentry-gatewayd.service
install -m 0644 "$root/systemd/logsentry-control.tmpfiles" /etc/tmpfiles.d/logsentry-control.conf
install -d -o root -g root -m 0755 /opt/logsentry/admin
install -m 0755 "$admin/uninstall.sh" /opt/logsentry/admin/uninstall.sh
install -m 0755 "$admin/telegram-admin.sh" /opt/logsentry/admin/telegram-admin.sh
install -m 0755 "$admin/update-node.py" /opt/logsentry/admin/update-node.py
systemctl daemon-reload
systemd-tmpfiles --create /etc/tmpfiles.d/logsentry-control.conf
if test "$mode" = source; then
  systemctl enable logsentry.timer logsentry-notify.timer
fi
echo "installed"
echo "运行 logsentryctl start 开启定时审计。"
