#!/bin/sh
set -eu
. "$(dirname "$0")/programs.sh"
systemd_unit="$HOME/.config/systemd/user/sameroot.service"
launch_agent_label=sameroot.node
launch_agent="$HOME/Library/LaunchAgents/$launch_agent_label.plist"
seconds_to_wait=40

has_systemd() {
  command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1
}

wait_for_the_node() {
  waited=0
  until node_answers; do
    if [ "$waited" -ge "$seconds_to_wait" ]; then
      echo "The node gives no answer after $seconds_to_wait s. Log: $1" >&2
      exit 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  echo "The node runs. Home: $node_home. Log: $1"
}

start_with_systemd() {
  if [ -e "$systemd_unit" ]; then
    echo "Using the existing unit $systemd_unit"
  else
    mkdir -p "$(dirname "$systemd_unit")"
    cat >"$systemd_unit" <<UNIT
[Unit]
Description=Sameroot node
Wants=network-online.target
After=network-online.target

[Service]
Environment="SAMEROOT_HOME=$node_home"
ExecStart="$(command -v samerootd)"
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
UNIT
  fi
  systemctl --user daemon-reload
  systemctl --user enable --now sameroot
  wait_for_the_node "journalctl --user -u sameroot"
  echo "To keep the node running without a login session: loginctl enable-linger \"\$USER\""
}

start_with_launchd() {
  node_log="$HOME/Library/Logs/sameroot.log"
  if [ -e "$launch_agent" ]; then
    echo "Using the existing LaunchAgent $launch_agent"
  else
    mkdir -p "$(dirname "$launch_agent")" "$(dirname "$node_log")"
    cat >"$launch_agent" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$launch_agent_label</string>
  <key>ProgramArguments</key><array><string>$(command -v samerootd)</string></array>
  <key>EnvironmentVariables</key><dict><key>SAMEROOT_HOME</key><string>$node_home</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>StandardOutPath</key><string>$node_log</string>
  <key>StandardErrorPath</key><string>$node_log</string>
</dict>
</plist>
PLIST
  fi
  launchctl bootstrap "gui/$(id -u)" "$launch_agent" 2>/dev/null ||
    launchctl kickstart "gui/$(id -u)/$launch_agent_label"
  wait_for_the_node "$node_log"
}

start_in_background() {
  mkdir -p "$node_home"
  node_log="$node_home/samerootd.log"
  SAMEROOT_HOME="$node_home" nohup samerootd >>"$node_log" 2>&1 </dev/null &
  wait_for_the_node "$node_log"
  echo "This machine has no systemd user session, so the node stops at a restart of the machine. /sameroot:setup starts it again."
}

case "${1:-}" in
  start)
    has_all_programs || { echo "The programs are not installed. Run install-programs.sh first." >&2; exit 1; }
    if node_answers; then
      echo "The node runs already. Home: $node_home"
    elif [ "$(uname -s)" = Darwin ]; then
      start_with_launchd
    elif has_systemd; then
      start_with_systemd
    else
      start_in_background
    fi
    ;;
  remove)
    if [ -e "$launch_agent" ]; then
      launchctl bootout "gui/$(id -u)/$launch_agent_label" 2>/dev/null || true
      rm "$launch_agent"
      echo "Removed $launch_agent. The memory in $node_home stays."
    elif [ -e "$systemd_unit" ]; then
      systemctl --user disable --now sameroot
      rm "$systemd_unit"
      systemctl --user daemon-reload
      echo "Removed $systemd_unit. The memory in $node_home stays."
    else
      echo "No service to remove."
    fi
    ;;
  *)
    echo "usage: node-service.sh start|remove" >&2
    exit 2
    ;;
esac
