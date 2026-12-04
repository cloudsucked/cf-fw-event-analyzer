#!/usr/bin/env bash
# ==============================================================================
# Compatibility wrapper — delegates to the single-source-of-truth onboarding kit
# at `onboarding/onboard.sh`.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
exec "${REPO_ROOT}/onboarding/onboard.sh" "$@"
