#!/usr/bin/env bash
# Run the ARTEX panel natively against the Docker stack: PostgreSQL and
# artex-runner stay in Docker (docker-compose.dev.yml publishes their ports on
# loopback), the panel runs as a local binary. A Go change then costs one
# incremental `go build` instead of a full image rebuild.
#
#   docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres artex-runner
#   docker compose stop artex
#   ./scripts/run-native.sh              # build the binary, then run the panel
#   ./scripts/run-native.sh --no-build   # run the existing ./artex as-is
#   ./scripts/run-native.sh --no-build -- -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788
#
# Everything after `--` is passed to the artex binary. The script reads the same
# .env the compose files use (ARTEX_ENV_FILE overrides the path) and never
# overwrites a variable that is already set in the environment.
#
# Root: the binary needs root for the executor uid drop (agents run as uid
# 10001) and for the runner-owned task directories, exactly like the image, so
# the script re-executes itself under sudo -E. Run it as a normal user and let
# sudo take over; passing -exec-uid=-1 is a development-only way out (the panel
# then starts with degraded isolation, and sandbox workers may not be able to
# write run directories).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

ENV_FILE=${ARTEX_ENV_FILE:-$ROOT/.env}
[[ -r $ENV_FILE ]] || { echo "[run-native] cannot read $ENV_FILE" >&2; exit 1; }

# Compose-style KEY=VALUE lines; comments and blank lines are skipped and a
# variable already present in the environment wins, as it does for compose.
while IFS= read -r line; do
	[[ $line =~ ^[[:space:]]*(#|$) ]] && continue
	[[ $line =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
	key=${BASH_REMATCH[1]}
	value=${BASH_REMATCH[2]}
	[[ -n ${!key:-} ]] && continue
	export "$key=$value"
done <"$ENV_FILE"

build=1
passthrough=()
while (($#)); do
	case $1 in
	--no-build) build=0 ;;
	--)
		shift
		passthrough=("$@")
		break
		;;
	-h | --help)
		sed -n '2,20p' "$0" | sed 's/^# \?//'
		exit 0
		;;
	*)
		echo "[run-native] unknown argument: $1 (pass binary flags after --)" >&2
		exit 2
		;;
	esac
	shift
done

: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is missing from $ENV_FILE}"
: "${ARTEX_RUNNER_TOKEN:?ARTEX_RUNNER_TOKEN is missing from $ENV_FILE}"

if ((build)); then
	# ARTEX_OUTPUT keeps the binary at the repository root, so the panel resolves
	# data/, keys/ and skills/ beside it exactly as the checkout expects.
	ARTEX_SKIP_NPM_CI=1 ARTEX_OUTPUT="$ROOT/artex" bash "$ROOT/build.sh"
fi
[[ -x $ROOT/artex ]] || { echo "[run-native] $ROOT/artex is missing; run without --no-build" >&2; exit 1; }

# The same database the compose stack uses, reached through the published port.
# ARTEX_PG_* (not a DSN) keeps special characters in the password unescaped.
export ARTEX_PG_HOST=${ARTEX_PG_HOST:-127.0.0.1}
export ARTEX_PG_PORT=${ARTEX_PG_PORT:-5432}
export ARTEX_PG_USER=${ARTEX_PG_USER:-${POSTGRES_USER:-artex}}
export ARTEX_PG_PASSWORD=${ARTEX_PG_PASSWORD:-$POSTGRES_PASSWORD}
export ARTEX_PG_DBNAME=${ARTEX_PG_DBNAME:-${POSTGRES_DB:-artex}}
# The runner in Docker, published by docker-compose.dev.yml. A local Magpie
# gateway is reached on 127.0.0.1 directly, so no host.docker.internal here.
export ARTEX_RUNNER_URL=${ARTEX_RUNNER_URL:-http://127.0.0.1:8789}
export ARTEX_RUNNER_TOKEN
# Keys beside the checkout (the same ones the image bind-mounts at /app/keys).
# Without this the panel treats the install directory as its key directory and
# locks it to 0700 at startup, which then blocks the executor uid from reaching
# the binary and data/ — the isolation self-test fails and the start stops.
export ARTEX_JWT_KEY_DIR=${ARTEX_JWT_KEY_DIR:-$ROOT/keys}

args=(-data "$ROOT/data" -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788)
args+=("${passthrough[@]}")

if [[ $(id -u) -ne 0 ]]; then
	echo "[run-native] re-executing under sudo (root keeps the executor uid drop and the runner-owned task dirs)"
	exec sudo -E -- "$ROOT/artex" "${args[@]}"
fi
exec "$ROOT/artex" "${args[@]}"
