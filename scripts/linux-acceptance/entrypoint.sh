#!/usr/bin/env bash
set -Eeuo pipefail

work_dir="$(mktemp -d /tmp/sm-pm1-XXXXXX)"
home_dir="$work_dir/sm-home"
known_hosts="$work_dir/ssh/known_hosts"
jump_config="$work_dir/sshd-jump.conf"
target_config="$work_dir/sshd-target.conf"
jump_host_key="$work_dir/ssh_host_jump_ed25519_key"
target_host_key="$work_dir/ssh_host_target_ed25519_key"
client_key="$work_dir/client_ed25519"

cleanup() {
  local status=$?
  for pid_file in "$work_dir/jump.pid" "$work_dir/target.pid"; do
    if [[ -s "$pid_file" ]]; then
      kill "$(<"$pid_file")" 2>/dev/null || true
    fi
  done
  rm -rf "$work_dir"
  exit "$status"
}
trap cleanup EXIT INT TERM

mkdir -p "$home_dir" "$(dirname "$known_hosts")" /run/sshd
chmod 700 "$home_dir" "$(dirname "$known_hosts")"
touch "$known_hosts"
chmod 600 "$known_hosts"

if ! id -u jump >/dev/null 2>&1; then
  useradd --create-home --shell /bin/sh jump
fi
if ! id -u target >/dev/null 2>&1; then
  useradd --create-home --shell /bin/sh target
fi
if ! id -u smaccept >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash smaccept
fi

jump_password="pm1-jump-password"
target_password="pm1-target-password"
printf 'jump:%s\n' "$jump_password" | chpasswd
printf 'target:%s\n' "$target_password" | chpasswd

ssh-keygen -q -t ed25519 -N '' -f "$jump_host_key"
ssh-keygen -q -t ed25519 -N '' -f "$target_host_key"
ssh-keygen -q -t ed25519 -N '' -f "$client_key"
chmod 600 "$jump_host_key" "$target_host_key"
chmod 600 "$client_key"

install -d -m 700 -o target -g target /home/target/.ssh
install -m 600 -o target -g target "$client_key.pub" /home/target/.ssh/authorized_keys

cat >"$jump_config" <<EOF
Port 2222
ListenAddress 127.0.0.1
PidFile $work_dir/jump.pid
HostKey $jump_host_key
UsePAM no
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitRootLogin no
PermitEmptyPasswords no
StrictModes no
AllowUsers jump
LogLevel QUIET
Subsystem sftp /usr/lib/openssh/sftp-server
EOF

cat >"$target_config" <<EOF
Port 2223
ListenAddress 127.0.0.1
PidFile $work_dir/target.pid
HostKey $target_host_key
UsePAM no
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitRootLogin no
PermitEmptyPasswords no
StrictModes no
AllowUsers target
LogLevel QUIET
Subsystem sftp /usr/lib/openssh/sftp-server
EOF

/usr/sbin/sshd -t -f "$jump_config"
/usr/sbin/sshd -t -f "$target_config"
/usr/sbin/sshd -f "$jump_config"
/usr/sbin/sshd -f "$target_config"

for port in 2222 2223; do
  for _ in $(seq 1 50); do
    if (echo >/dev/tcp/127.0.0.1/"$port") >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  if ! (echo >/dev/tcp/127.0.0.1/"$port") >/dev/null 2>&1; then
    echo "OpenSSH listener did not become ready" >&2
    exit 1
  fi
done

export SM_HOME="$home_dir"
export SM_KNOWN_HOSTS="$known_hosts"
export HOME="$work_dir/home"
mkdir -p "$HOME"
chmod 700 "$HOME"

python3 /workspace/scripts/linux-acceptance/accept.py \
  --sm /workspace/target/release/sm \
  --home "$SM_HOME" \
  --known-hosts "$SM_KNOWN_HOSTS" \
  --client-key "$client_key"

# Repeat the same end-to-end matrix as an unprivileged user.  The client key
# and the complete temporary acceptance home are owned only by this fixture
# user; no host credentials or the root fixture home are reused.
nonroot_work_dir="$(mktemp -d /tmp/sm-pm1-nonroot-XXXXXX)"
nonroot_home="$nonroot_work_dir/sm-home"
nonroot_known_hosts="$nonroot_work_dir/ssh/known_hosts"
nonroot_client_key="$nonroot_work_dir/client_ed25519"
install -d -m 700 -o smaccept -g smaccept "$nonroot_home" "$(dirname "$nonroot_known_hosts")"
install -m 600 -o smaccept -g smaccept "$client_key" "$nonroot_client_key"
touch "$nonroot_known_hosts"
chown smaccept:smaccept "$nonroot_known_hosts"
chmod 600 "$nonroot_known_hosts"
chown -R smaccept:smaccept "$nonroot_work_dir"

runuser -u smaccept -- env \
  HOME="$nonroot_work_dir/home" \
  SM_HOME="$nonroot_home" \
  SM_KNOWN_HOSTS="$nonroot_known_hosts" \
  python3 /workspace/scripts/linux-acceptance/accept.py \
    --sm /workspace/target/release/sm \
    --home "$nonroot_home" \
    --known-hosts "$nonroot_known_hosts" \
    --client-key "$nonroot_client_key" \
    --non-root
