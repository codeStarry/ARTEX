#!/usr/bin/env bash
# Quick control of the native development panel: the panel runs as a local
# binary, PostgreSQL and the sandbox runner stay in Docker (their ports are
# published by docker-compose.dev.yml). Rebuilding the panel image is never
# needed for a code change.
#
#   scripts/artex-dev.sh start [--build|--full]   start; --build recompiles the Go binary,
#                                                 --full rebuilds the frontend + binary
#   scripts/artex-dev.sh restart [--build|--full] stop, then start
#   scripts/artex-dev.sh stop              stop the panel (PostgreSQL and the runner keep running)
#   scripts/artex-dev.sh status            process, UI, runner and container state
#   scripts/artex-dev.sh logs [-f]         last 100 log lines, -f to follow
#   scripts/artex-dev.sh rebuild           go build -tags embedui (Go changes only, seconds)
#   scripts/artex-dev.sh rebuild-ui        full build.sh: frontend + binary (UI changes)
#
# The panel listens on http://127.0.0.1:8787 and logs to /tmp/artex-native.log
# (override with ARTEX_DEV_LOG). It runs as root, as the Docker image does: the
# executor uid drop and the sandbox task directories need it. Only PostgreSQL
# and the runner port are published, on loopback, by the dev overlay.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
BIN=$ROOT/artex
LOG=${ARTEX_DEV_LOG:-/tmp/artex-native.log}
HEALTH=http://127.0.0.1:8787/api/health
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.dev.yml)

die() {
	echo "[artex-dev] $*" >&2
	exit 1
}

# sudo -n keeps a password prompt from hanging a background start. The exit
# status of the wrapped command is passed through untouched: `kill -0` on a
# process that has just exited returns 1, which is an answer, not a sudo
# failure. Callers that need a command to succeed check it themselves.
as_root() {
	if [[ $(id -u) -eq 0 ]]; then
		"$@"
	else
		sudo -n -E "$@"
	fi
}

panel_pid() {
	pgrep -f "^$BIN -data " | head -1 || true
}

# The panel runs as root, so an unprivileged `kill -0` answers EPERM and would
# read as "already gone". Every liveness check goes through sudo.
alive() { as_root kill -0 "$1" 2>/dev/null; }

is_up() { curl -fsS -m 2 "$HEALTH" >/dev/null 2>&1; }

ensure_infra() {
	command -v docker >/dev/null 2>&1 || die "docker is not installed; PostgreSQL and the runner are started with docker compose"
	"${COMPOSE[@]}" up -d postgres artex-runner >/dev/null
}

wait_ready() {
	local pid=$1
	for _ in $(seq 1 40); do
		if is_up; then
			return 0
		fi
		if ! alive "$pid"; then
			tail -n 20 "$LOG" >&2
			die "the panel exited during startup (see $LOG)"
		fi
		sleep 0.5
	done
	tail -n 20 "$LOG" >&2
	die "the panel did not answer $HEALTH within 20s (see $LOG)"
}

rebuild_go() {
	[[ -d server/webui/dist ]] || die "server/webui/dist is missing; run 'scripts/artex-dev.sh rebuild-ui' first"
	# Same identity build.sh stamps, so the UI banner names the checkout.
	local version revision
	version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
	revision=$(git rev-parse HEAD 2>/dev/null || true)
	echo "[artex-dev] go build -tags embedui ($version)"
	go build -tags embedui -ldflags "-X main.version=$version -X main.revision=$revision" -o "$BIN" ./cmd/artex
}

rebuild_ui() {
	echo "[artex-dev] full build (frontend + binary)"
	ARTEX_SKIP_NPM_CI=1 ARTEX_OUTPUT="$BIN" bash "$ROOT/build.sh"
}

start() {
	local build=0 full=0
	case ${1:-} in
	--build) build=1 ;;
	--full) full=1 ;;
	esac
	local pid
	pid=$(panel_pid)
	if [[ -n $pid ]]; then
		echo "[artex-dev] already running (pid $pid) on http://127.0.0.1:8787"
		return 0
	fi
	if ((full)); then
		rebuild_ui
	elif ((build)); then
		rebuild_go
	elif [[ ! -x $BIN ]]; then
		rebuild_ui
	fi
	ensure_infra
	# run-native.sh loads .env, derives the panel environment and starts the
	# binary; --no-build keeps it from rebuilding what start already decided.
	as_root setsid nohup "$ROOT/scripts/run-native.sh" --no-build >"$LOG" 2>&1 </dev/null &
	local started
	started=$!
	# The launcher exits immediately (setsid + nohup); follow the real binary.
	sleep 1
	pid=$(panel_pid)
	[[ -n $pid ]] || {
		wait "$started" || true
		tail -n 20 "$LOG" >&2
		die "the panel did not start (see $LOG); if sudo asked for a password, run 'sudo -v' once"
	}
	wait_ready "$pid"
	echo "[artex-dev] running (pid $pid): http://127.0.0.1:8787  log: $LOG"
}

stop() {
	local pid
	pid=$(panel_pid)
	if [[ -z $pid ]]; then
		echo "[artex-dev] not running"
		return 0
	fi
	as_root kill -TERM "$pid" 2>/dev/null || true
	for _ in $(seq 1 30); do
		alive "$pid" || {
			echo "[artex-dev] stopped (pid $pid)"
			return 0
		}
		sleep 0.5
	done
	as_root kill -KILL "$pid" 2>/dev/null || true
	echo "[artex-dev] killed (pid $pid) after a 15s graceful wait"
}

status() {
	local pid
	pid=$(panel_pid)
	if [[ -n $pid ]]; then
		echo "panel:   running (pid $pid)"
	elif is_up; then
		echo "panel:   something answers $HEALTH but is not $BIN"
	else
		echo "panel:   stopped"
	fi
	is_up && echo "ui:      ok  http://127.0.0.1:8787" || echo "ui:      not answering"
	echo "log:     $LOG"
	if command -v docker >/dev/null 2>&1; then
		"${COMPOSE[@]}" ps --format 'container: {{.Name}}  {{.Status}}  {{.Ports}}' 2>/dev/null || true
	fi
}

usage() { sed -n '2,20p' "$0" | sed 's/^# \?//'; }

cmd=${1:-start}
[[ $# -gt 0 ]] && shift
case $cmd in
start) start "$@" ;;
restart)
	stop
	start "$@"
	;;
stop) stop ;;
status) status ;;
logs)
	if [[ ${1:-} == -f ]]; then
		tail -n 100 -f "$LOG"
	else
		tail -n 100 "$LOG"
	fi
	;;
rebuild) rebuild_go ;;
rebuild-ui) rebuild_ui ;;
-h | --help | help) usage ;;
*) usage && exit 2 ;;
esac
