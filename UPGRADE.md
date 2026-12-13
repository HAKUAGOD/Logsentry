# LogSentry 2.x upgrade notes

## Dependencies

On Debian 13 or Ubuntu 22.04 and later, install the development packages before configuring CMake. Ubuntu needs the universe repository.

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config libssl-dev \
  libsystemd-dev libcurl4-openssl-dev nlohmann-json3-dev \
  zlib1g-dev libyaml-cpp-dev libsqlite3-dev libre2-dev ca-certificates openssl qrencode
```

## Upgrade from the Python/pre-2.0 installation

Run the installer as root after building the C++ binary. If the existing
configuration contains `llm.api_key`, `redaction.hmac_key`, or inline Telegram
tokens, the installer backs up the YAML under
`/etc/logsentry/migration-backups/`, moves secrets into private credential
files, and validates the converted configuration before replacing it.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
sudo sh scripts/install.sh build
sudo logsentryctl doctor
sudo logsentryctl validate
sudo logsentryctl start
```

If migration fails, the original configuration remains in place. Fix the
reported YAML line or secret conflict and rerun the installer.

## Manual run and notifications

`logsentryctl run-now` runs the audit as the `logsentry` service account so
state and reports remain readable by `logsentry-notify.service`.

```bash
sudo logsentryctl run-now
sudo systemctl start logsentry-notify.service
sudo logsentryctl notify-test
```

Telegram notifications remain outbound-only by default. For private administrator
commands, follow the [gateway setup guide](README.md#一个-telegram-bot-管理多台机器).
Upgrade the gateway and all managed nodes together. Restart the active gateway,
approval, agent and broker services after upgrading.

## Evidence review

Every evidence ID cited by a local finding is retained in the run summary.
Inspect one directly with:

```bash
sudo logsentryctl evidence 2026-08-19T04-07-49 3053db0e7e68
```

The output contains the source, normalized message, severity, count, time
range, and redacted samples needed for manual review.

## Complete removal

Keep configuration and reports:

```bash
sudo logsentryctl uninstall
```

Remove the old virtual environment, units, credentials, state and reports:

```bash
sudo logsentryctl uninstall --purge --dry-run
sudo logsentryctl uninstall --purge --yes
sudo sh scripts/verify-uninstalled.sh --purged
```
