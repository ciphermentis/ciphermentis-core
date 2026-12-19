#!/bin/sh
# Per-user scheduler for this checkout. No root access or background daemon.
set -eu
umask 077
cd "$(dirname "$0")/.."
root=$(pwd -P)
label=com.ciphermentis.core.tests
domain="gui/$(id -u)"
job="$domain/$label"
plist="$HOME/Library/LaunchAgents/$label.plist"
logs="$HOME/Library/Logs/$label"
export PATH="$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin"

check_owner() {
    if [ ! -f "$plist" ] || [ -L "$plist" ] ||
       [ "$(plutil -extract Label raw "$plist")" != "$label" ] ||
       [ "$(plutil -extract WorkingDirectory raw "$plist")" != "$root" ]; then
        echo "No matching installation for $root" >&2
        exit 1
    fi
}

case "${1:-}" in
    install)
        if [ -e "$plist" ] || [ -L "$plist" ]; then
            check_owner
        else
            mkdir -p "$HOME/Library/LaunchAgents" "$logs"
            temp=$(mktemp "$logs/job.XXXXXXXX")
            plutil -create xml1 "$temp"
            plutil -insert Label -string "$label" "$temp"
            plutil -insert WorkingDirectory -string "$root" "$temp"
            plutil -insert ProgramArguments -json '["/bin/sh","scripts/nightly-macos.sh","run"]' "$temp"
            plutil -insert StartCalendarInterval -json '{"Hour":2,"Minute":17}' "$temp"
            plutil -insert ProcessType -string Background "$temp"
            plutil -insert LowPriorityIO -bool true "$temp"
            plutil -insert StandardErrorPath -string "$logs/launch-errors.log" "$temp"
            plutil -lint "$temp"
            mv -n "$temp" "$plist"
            check_owner
        fi
        if ! launchctl print "$job" >/dev/null 2>&1; then
            launchctl bootstrap "$domain" "$plist"
        fi
        launchctl print "$job" >/dev/null
        echo "Scheduled $label at 02:17 local time for $root"
        ;;
    run)
        mkdir -p "$logs"
        export CARGO_TARGET_DIR="$root/target/nightly"
        export CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=stable
        exec >"$logs/latest.log" 2>&1
        echo "Started $(date '+%F %T %Z') in $root"
        trap '
            result=$?
            echo "Finished $(date "+%F %T %Z") with exit code $result"
            if [ "$result" -ne 0 ]; then
                cp "$logs/latest.log" "$logs/last-failure.log"
            fi
        ' EXIT
        rustc -Vv
        sh scripts/test-scenarios.sh 10
        # Avoid reading the script again if the checkout changed during the run.
        exit 0
        ;;
    status)
        check_owner
        launchctl print "$job" | grep -E '^[[:space:]](state|runs|last exit code) ='
        if [ -f "$logs/latest.log" ]; then tail -5 "$logs/latest.log"; fi
        echo "Logs: $logs"
        ;;
    uninstall)
        check_owner
        if launchctl print "$job" >/dev/null 2>&1; then
            launchctl bootout "$job"
        fi
        mv "$plist" "$logs/disabled-$(date +%Y%m%d-%H%M%S).plist"
        echo "Unscheduled $label. Logs retained in $logs"
        ;;
    *)
        echo "Usage: sh scripts/nightly-macos.sh install|status|uninstall" >&2
        exit 2
        ;;
esac
