#!/usr/bin/env bash

set -euo pipefail

IMAGE="docker.io/rustlang/rust:nightly-slim"
BUILD_USER="$(id -un)"
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log_info() {
    echo -e "\033[1;34m[INFO]\033[0m $1"
}

log_error() {
    echo -e "\033[1;31m[ERROR]\033[0m $1" >&2
}

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Build litterbox and lbx-init inside a Podman container.

Options:
  --headless   Build litterbox without GUI (eframe) dependencies
  --release    Build in release mode (default)
  --debug      Build in debug mode
  -h, --help   Show this help message
EOF
}

check_dependencies() {
    if ! command -v podman &> /dev/null; then
        log_error "Podman is not installed or not in PATH."
        exit 1
    fi
}

main() {
    local profile="--release"
    local headless=false

    for arg in "$@"; do
        case "$arg" in
            --headless)
                headless=true
                ;;
            --release)
                profile="--release"
                ;;
            --debug)
                profile=""
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $arg"
                usage >&2
                exit 1
                ;;
        esac
    done

    local compile_args=()
    if [[ -n "$profile" ]]; then
        compile_args+=("$profile")
    fi
    if [[ "$headless" == true ]]; then
        compile_args+=("--headless")
    fi

    log_info "Checking prerequisites..."
    check_dependencies

    local tty_flags=()
    if [[ -t 0 && -t 1 ]]; then
        tty_flags=(-it)
    fi

    log_info "Starting build in container..."
    log_info "User: $BUILD_USER"
    log_info "Image: $IMAGE"
    log_info "Compile flags: ${compile_args[*]:-(debug)}"

    if podman run ${tty_flags[@]+"${tty_flags[@]}"} --rm \
        --network=host \
        --security-opt=label=disable \
        --tmpfs=/tmp \
        --userns=keep-id \
        --user=root \
        --env "BUILD_USER=$BUILD_USER" \
        --volume="$PROJECT_ROOT:/build:rw" \
        --pull=missing \
        "$IMAGE" \
        /bin/bash -c '
            set -euo pipefail
            echo "Installing dependencies..."
            apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
                pkg-config libssl-dev libcurl4-openssl-dev
            HOST_ARCH="$(rustc -vV | sed -n "s/^host: //p" | cut -d- -f1)"
            rustup component add rust-src
            rustup target add "${HOST_ARCH}-unknown-linux-musl"
            echo "Switching to user ${BUILD_USER} for build..."
            cd /build
            exec runuser -w PATH,RUSTUP_HOME,CARGO_HOME -u "${BUILD_USER}" -- /bin/bash /build/compile.sh "$@"
        ' _ ${compile_args[@]+"${compile_args[@]}"}; then
        log_info "Build completed successfully!"
    else
        log_error "Build failed."
        exit 1
    fi
}

main "$@"
