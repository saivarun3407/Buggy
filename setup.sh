#!/usr/bin/env bash
# Set Buggy up from this checkout, in one command:
#
#   git clone https://github.com/saivarun3407/Buggy.git && cd Buggy && ./setup.sh
#
# Then type `buggy`. It asks for an API key or uses your Claude Code / Codex
# subscription, then an engagement name and a target URL (or a chat).
#
# What this does:
#   1. checks Docker and Docker Compose v2 (the only hard requirement);
#   2. builds the `buggy` launcher (with Go if you have it, else in a Go container);
#   3. builds every image the stack starts, from this checkout (tag :dev);
#   4. lays out ~/.buggy (or $BUGGY_HOME) to use those files and images;
#   5. installs a `buggy` command on your PATH.
#
# Run it again after `git pull` to rebuild. Your settings and engagements in
# ~/.buggy are kept. BUGGY_SKIP_IMAGES=1 rebuilds only the launcher.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
home="${BUGGY_HOME:-$HOME/.buggy}"
tag="dev"
go_image="golang:1.25"

say()  { printf '\033[36m●\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m✓\033[0m %s\n' "$*"; }
fail() { printf '\033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }

# ── 1. Docker ───────────────────────────────────────────────────────
command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Install Docker Desktop: https://docs.docker.com/get-docker/"
docker info >/dev/null 2>&1 || fail "Docker is installed but not running. Start Docker Desktop, then run ./setup.sh again."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is missing. Update Docker Desktop (or install the compose plugin)."
ok "Docker and Compose v2"

# ── 2. The launcher ─────────────────────────────────────────────────
os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) fail "unsupported CPU: $(uname -m)" ;;
esac
ldflags="-X github.com/saivarun3407/buggy/clients/launcher/cmd.version=${tag}"
say "Building the buggy launcher..."
if command -v go >/dev/null 2>&1; then
  (cd "$repo/clients/launcher" && go build -ldflags "$ldflags" -o bin/buggy)
else
  say "Go is not installed; building in a Go container ($go_image)."
  docker run --rm -v "$repo/clients/launcher:/src" -w /src \
    -e GOOS="$os" -e GOARCH="$arch" -e CGO_ENABLED=0 -e GOTOOLCHAIN=auto \
    "$go_image" go build -ldflags "$ldflags" -o bin/buggy
fi
ok "Launcher: $repo/clients/launcher/bin/buggy"

# ── 3. Images ───────────────────────────────────────────────────────
# The compose file refuses to render without its secrets; the build gets
# throwaway ones (the real ones are generated in ~/.buggy/.env on first run).
if [[ "${BUGGY_SKIP_IMAGES:-}" = "1" ]]; then
  say "Skipping the image build (BUGGY_SKIP_IMAGES=1)."
else
  build_env="$(mktemp)"
  trap 'rm -f "$build_env"' EXIT
  "$repo/scripts/ensure-stack-secrets.sh" "$build_env" >/dev/null
  say "Building the images from this checkout (the first time takes a while)..."
  (cd "$repo" && BUGGY_VERSION="$tag" BUGGY_HOME="$home" \
    docker compose --env-file "$build_env" -f docker-compose.yml --profile cli build)
  ok "Images built (tag :$tag)"
fi

# ── 4. The Buggy home ───────────────────────────────────────────────
# The launcher reads the compose files and config from its home; they point
# back at this checkout, so a later `git pull` + ./setup.sh is all an update needs.
mkdir -p "$home/workspace" "$home/control" "$home/audit" "$home/browsed" "$home/telemetry"
mkdir -p "$home/secrets" && chmod 700 "$home/secrets"
for file in docker-compose.yml docker-compose.lite.yml docker-compose.lab.yml docker-compose.demo.yml .env.example; do
  if [[ -f "$repo/$file" ]]; then cp -f "$repo/$file" "$home/$file"; fi
done
for dir in config containers; do
  if [[ -e "$home/$dir" ]] && [[ ! -L "$home/$dir" ]]; then
    say "Keeping your own $home/$dir (not a link to this checkout)."
  else
    ln -sfn "$repo/$dir" "$home/$dir"
  fi
done
ok "Buggy home: $home"

# ── 5. The `buggy` command ──────────────────────────────────────────
# A writable folder already on PATH if there is one, else ~/.local/bin.
bin_dir=""
for candidate in "$HOME/.local/bin" "$HOME/bin" "/opt/homebrew/bin" "/usr/local/bin"; do
  case ":$PATH:" in *":$candidate:"*) ;; *) continue ;; esac
  if [[ -d "$candidate" ]] && [[ -w "$candidate" ]]; then
    bin_dir="$candidate"
    break
  fi
done
if [[ -z "$bin_dir" ]]; then
  bin_dir="$HOME/.local/bin"
  mkdir -p "$bin_dir" || fail "cannot create $bin_dir for the buggy command"
fi
cat >"$bin_dir/buggy" <<EOF
#!/bin/sh
# Installed by $repo/setup.sh: the launcher built from that checkout, using
# the images it built (tag :$tag) and the Buggy home below.
export BUGGY_VERSION="\${BUGGY_VERSION:-$tag}"
export BUGGY_HOME="\${BUGGY_HOME:-$home}"
exec "$repo/clients/launcher/bin/buggy" "\$@"
EOF
chmod 755 "$bin_dir/buggy"
ok "Command: $bin_dir/buggy"

echo
case ":$PATH:" in
  *":$bin_dir:"*)
    printf 'Done. Type \033[1mbuggy\033[0m to start.\n' ;;
  *)
    shell_rc="$HOME/.zshrc"; [[ "$(basename "${SHELL:-}")" = "bash" ]] && shell_rc="$HOME/.bashrc"
    printf 'Done. %s is not on your PATH yet. Run this once:\n\n' "$bin_dir"
    # shellcheck disable=SC2016 # $PATH is printed for the user to run, not expanded here
    printf '  echo '\''export PATH="%s:$PATH"'\'' >> %s && source %s\n\n' "$bin_dir" "$shell_rc" "$shell_rc"
    printf 'Then type \033[1mbuggy\033[0m to start.\n' ;;
esac
