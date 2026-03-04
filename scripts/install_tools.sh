#!/usr/bin/env bash
set -euo pipefail

echo "Installing external CLI tools for CRQ scanner (passive-only: amass, httpx, optional nuclei)..."

if command -v apt-get >/dev/null 2>&1; then
  echo "[Ubuntu/Debian] Using apt-get + Go installs"
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends \
    golang-go \
    git

  export GOPATH="${GOPATH:-$HOME/go}"
  export PATH="$GOPATH/bin:$PATH"

  echo "Installing amass via go install..."
  go install -v github.com/owasp-amass/amass/v4/...@latest

  echo "Installing httpx via go install..."
  go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

  echo "Installing nuclei via go install (optional)..."
  if ! go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest; then
    echo "nuclei installation failed; continuing without it."
  fi

elif command -v brew >/dev/null 2>&1; then
  echo "[macOS] Using Homebrew + Go installs"
  brew install go git

  export GOPATH="${GOPATH:-$HOME/go}"
  export PATH="$GOPATH/bin:$PATH"

  echo "Installing amass via go install..."
  go install -v github.com/owasp-amass/amass/v4/...@latest

  echo "Installing httpx via go install..."
  go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

  echo "Installing nuclei via go install (optional)..."
  if ! go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest; then
    echo "nuclei installation failed; continuing without it."
  fi

else
  echo "Unsupported platform for automatic install."
  echo "Please install the following manually:"
  echo "  - Go toolchain (>=1.18)"
  echo "  - amass:    go install github.com/owasp-amass/amass/v4/...@latest"
  echo "  - httpx:    go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
  echo "  - nuclei:   go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest (optional)"
fi

echo "Tool installation script completed."

