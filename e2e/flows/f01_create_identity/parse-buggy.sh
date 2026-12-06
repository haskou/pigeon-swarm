# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The planted-bug control of selftest.sh: the parsers of parse.sh, each
# replaced by a plausible but wrong one. Sourced after parse.sh by
# `selftest.sh --control`. PLANTED names every bug; selftest.sh must catch each
# one BY NAME, with a case of the group of that name (a bug that only some other
# group's case happens to trip is a missed bug). Add a bug here and its group
# there together: selftest.sh refuses a group that has no planted bug and a
# planted bug that has no group.

export PLANTED="seed checked_seed grid_lines typed_forms seed_forms form_patterns plant_forms asked_group account_id published_prekeys prefix digest label pcap_magic packets_to subnet dockerfile_inputs"

# Bug: accepts any run of numbered groups, so a second grid (a seed that was
# shown twice) or a missing group passes.
f01_seed() {
  f01_groups "${1:-}" | awk '{ printf "%s", $2 } END { printf "\n" }'
}

# Bug: the checked seed is the plain seed, the letters dropped, so a recovery
# that is meant to carry the check letters never does.
f01_checked_seed() {
  f01_seed "${1:-}"
}

# Bug: keeps the leading blanks of each line, so a log line that copied a grid
# line without them is not found by its pattern.
f01_grid_lines() {
  f01_seed "${1:-}" >/dev/null || return 1
  printf '%s\n' "${1:-}" | awk 'NF == 8'
}

# Bug: forgets the 64 characters without the letters, so a log line that
# printed the canonical seed is not found.
f01_typed_forms() {
  fb_checked=${1:-}
  [ "${#fb_checked}" -eq 80 ] || return 1
  printf '%s\n' "$fb_checked" "$(f01_shown_seed "$fb_checked")"
}

# Bug: the typed forms only, so the grid lines as the CLI printed them are in
# no pattern.
f01_seed_forms() {
  fb_checked=$(f01_checked_seed "${1:-}") || return 1
  f01_typed_forms "$fb_checked"
}

# Bug: the variants of the first form only.
f01_form_patterns() {
  [ -n "${2:-}" ] || return 2
  canary_variants "$(printf '%s\n' "${2:-}" | head -n 1)" >>"${1:-}"
}

# Bug: every form in one file, so the control of one form is found through
# another form's pattern.
f01_plant_forms() {
  [ -n "${2:-}" ] || return 2
  mkdir -p "${1:-}/form-1" || return 2
  printf '%s\n' "${2:-}" | sed 's/^/log line /' >"${1:-}/form-1/leaky.log"
}

# Bug: takes the first question instead of the last, so after a wrong answer the
# flow answers a seed that no longer exists.
f01_asked_group() {
  printf '%s\n' "${1:-}" | awk 'index($0, "Type group ") { split(substr($0, index($0, "Type group ") + 11), p, " "); print p[1]; exit }'
}

# Bug: a short id is good enough, and upper case too.
f01_account_id() {
  printf '%s\n' "${1:-}" | awk '$1 == "account-id" { print $2; exit }'
}

# Bug: any line with the count passes, published or not.
f01_published_prekeys() {
  printf '%s\n' "${1:-}" | awk '{ for (i = 1; i <= NF; i++) if (index($i, "one_time_prekeys=") == 1) print substr($i, 18) }'
}

# Bug: any `pigeon-` name is good, so an empty rest, a capital, an underscore, a
# slash or a hyphen at either end passes.
f01_prefix_ok() {
  case "${1:-}" in pigeon-*) return 0 ;; esac
  return 1
}

# Bug: hashes the file names and not their contents, so an edited source does not
# change the digest and a stale image reads as fresh.
f01_inputs_digest() {
  fb_root=${1:-}
  [ -d "$fb_root" ] || return 2
  fb_inputs=$(f01_dockerfile_inputs "$fb_root") || return 2
  # shellcheck disable=SC2086 # the inputs are paths without white space
  (cd "$fb_root" && find $fb_inputs -type f ! -path '*/target/*' | LC_ALL=C sort) | cksum | awk '{ printf "%064x\n", $1 }'
}

# Bug: an image without the label is as good as a labelled one.
f01_label_ok() {
  [ -z "${2:-}" ] || [ "${2:-}" = "${1:-}" ]
}

# Bug: any four bytes are a capture.
f01_pcap_magic_ok() {
  fb_magic=${1:-}
  [ "${#fb_magic}" -eq 8 ]
}

# Bug: every packet line counts, whoever it is addressed to.
f01_packets_to() {
  printf '%s\n' "${1:-}" | awk '/ > / { n++ } END { print n + 0 }'
}

# Bug: the first line is the subnet, whatever it is (an IPv6 prefix, an empty
# line, text).
f01_subnet() {
  printf '%s\n' "${1:-}" | awk 'NR == 1 { print; exit }'
}

# Bug: the list of inputs is a hand copy of what the Dockerfiles copied on the
# day it was typed, so a COPY added later is never hashed.
f01_dockerfile_inputs() {
  [ -d "${1:-}" ] || return 2
  printf '%s\n' .dockerignore Cargo.lock Cargo.toml Dockerfile apps crates e2e/cli/Dockerfile rust-toolchain.toml tools/dev/product-artifact-check.sh
}
