# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Why not a standard tool: no standard tool maps a git worktree to the mounts and target volume of a ./dev container and refuses a current directory in another tree.
# Sourced by ./dev (POSIX sh), by tools/dev/dev-worktree-selftest.sh and by
# tools/studio/worktree.sh (docs/dev.md, "Card worktrees").
#
# A card worktree is a git worktree of the main tree, created at
# <main>-wt/ps-NNN (for example ../new-pigeon-swarm-wt/ps-<n> next to the main
# tree). ./dev started from inside it mounts that worktree at /w (so a source
# path is /w/... in every tree and the sccache keys of the same source match),
# uses a target volume of its own, refuses to run for a current directory in
# another tree of the same repository, and mounts the linked tooling paths
# read-only at their host path so the absolute links resolve in the container.
# The functions only read paths: they run no git command and touch no docker
# object, so ./dev can use them before docker.
#
# Trees are compared by identity, never by spelling: a path
# is resolved with a PWD-independent resolver (the shell builtin `pwd -P` keeps the
# spelling the caller typed, other-case spellings reach the same tree on APFS), the
# tree of a directory is found by walking up to a .git, and two paths are the same
# tree when `-ef` says they are the same file. The nearest .git is not enough:
# a repository nested in a tree (a clone under spikes/, a submodule) hides
# the tree around it, so the refusal walks EVERY enclosing tree up to / and refuses
# at the first one that belongs to the family of ./dev's tree without being it.
#
# Known over-refusals, kept on purpose (a refusal is the safe side): a card worktree
# that is itself a submodule or has a .git symlink is refused as unclassifiable, and a
# submodule of a card worktree whose gitdir sits under <main>/.git/worktrees/ is
# another tree of the family, so ./dev of the worktree refuses to run from inside it.
#
# Functions (all print on stdout; refusals print "dev: ..." on stderr):
#   dev_tree_canon <dir>               prints the physical path of <dir> (status 1 when it is not a directory)
#   dev_tree_root_of <dir>             prints the nearest ancestor-or-self of <dir> that holds a .git
#   dev_tree_kind <root>               prints main | worktree | none | unknown for the tree <root>;
#                                      a .git symlink, and a tree inside the worktrees folder
#                                      that is not a worktree (no .git, or a .git directory),
#                                      are unknown
#   dev_tree_in_worktrees_folder <root>
#                                      status 0 when the parent folder of <root> is named like the
#                                      folder of the card worktrees (ends in -wt), 1 when it is not,
#                                      2 when the parent folder cannot be resolved
#   dev_tree_main_of <root>            prints the main tree of the card worktree <root>;
#                                      status 1 when <root> is not a worktree of a clone
#   dev_tree_family_main <root>        prints the main tree of <root> (itself for a main tree);
#                                      status 1 for a tree without or with an unclassifiable .git
#   dev_tree_within <dir> <tree>       status 0 when <dir> is <tree> or below it
#   dev_tree_worktrees_dir <main>      prints the folder that holds the card worktrees
#   dev_tree_volume_for_name <name>    prints the target volume of the worktree folder <name>
#   dev_tree_default_volume <root>     prints the default target volume of the tree <root>
#   dev_tree_refuse_foreign_cwd <root> <cwd>
#                                      status 1 with a message when any tree enclosing <cwd> is a
#                                      tree of the family other than <root> (before reaching
#                                      <root> itself), or <root> cannot be classified
#   dev_tree_studio_link_targets <root> prints, one per line, the main-tree path behind every
#                                      linked tooling path of the card worktree <root>
#   dev_tree_git_mount <root>          prints the common git directory (the main tree's .git) of the card
#                                      worktree <root>, spelled as its .git file spells it, when it is a
#                                      plain absolute path to a directory; nothing otherwise, and nothing
#                                      for a main tree (git inside the container needs it)

# Volume of the main tree; a worktree appends its card name (docs/dev.md, "Card worktrees").
DEV_TREE_MAIN_VOLUME=pigeon-target

# Suffix of the folder that holds the card worktrees: <main>-wt (docs/dev.md, "Card worktrees").
DEV_TREE_WORKTREES_SUFFIX=-wt

# Maintainer-held paths a card worktree links to the main tree (tools/studio/worktree.sh keeps the
# same list in LINKED_REQUIRED and LINKED_OPTIONAL; both selftests compare them).
DEV_TREE_LINKED_STUDIO_PATHS="AGENTS.md CLAUDE.md .studio .claude planning kw kw.cmd studio studio.cmd tools/kanban tools/studio"

dev_tree_canon() {
  _dt_canon_out=$(
    cd -P -- "$1" >/dev/null 2>&1 || exit 1
    # The builtin `pwd -P` trusts $PWD, which keeps the spelling the caller typed;
    # /bin/pwd asks the kernel (on APFS it returns the case on disk).
    if [ -x /bin/pwd ]; then env -u PWD /bin/pwd -P; else unset PWD; pwd -P; fi
  ) || return 1
  # Command substitution drops trailing newlines: a folder named "x<newline>" would read back as
  # "x", which is another folder, a link out of the tree, or nothing. The answer
  # must be the very directory that was asked for; a name that cannot be read back exactly is
  # refused, never guessed.
  [ "$_dt_canon_out" -ef "$1" ] || return 1
  printf '%s\n' "$_dt_canon_out"
}

dev_tree_root_of() {
  _dt_dir=$(dev_tree_canon "$1") || return 2
  while :; do
    if [ -e "$_dt_dir/.git" ] || [ -h "$_dt_dir/.git" ]; then
      printf '%s\n' "$_dt_dir"
      return 0
    fi
    [ "$_dt_dir" = / ] && return 1
    _dt_dir=$(dev_tree_canon "$_dt_dir/..") || return 2
  done
}

dev_tree_main_of() {
  _dt_root=$1
  [ -f "$_dt_root/.git" ] || return 1
  _dt_line=
  IFS= read -r _dt_line <"$_dt_root/.git" || [ -n "$_dt_line" ] || return 1
  case "$_dt_line" in
    "gitdir: "*) ;;
    *) return 1 ;;
  esac
  _dt_gitdir=${_dt_line#gitdir: }
  case "$_dt_gitdir" in
    /*/.git/worktrees/*)
      # An absolute gitdir: the main tree may be gone or reached through a symlink.
      _dt_main=${_dt_gitdir%/.git/worktrees/*}
      if _dt_phys=$(dev_tree_canon "$_dt_main"); then _dt_main=$_dt_phys; fi
      ;;
    [!/]*/.git/worktrees/*)
      # A relative gitdir (git worktree.useRelativePaths=true) is relative to the tree root.
      _dt_main=$(dev_tree_canon "$_dt_root/${_dt_gitdir%/.git/worktrees/*}") || return 1
      ;;
    *) return 1 ;;
  esac
  printf '%s\n' "$_dt_main"
}

dev_tree_in_worktrees_folder() {
  # A parent that cannot be read back exactly is not known to be outside a -wt folder.
  _dt_parent=$(dev_tree_canon "$1/..") || return 2
  case "${_dt_parent##*/}" in
    *"$DEV_TREE_WORKTREES_SUFFIX") return 0 ;;
    *) return 1 ;;
  esac
}

dev_tree_kind() {
  _dt_root=$1
  if [ -h "$_dt_root/.git" ]; then
    # git never makes its .git a symlink; a link to a directory would read as a main tree.
    echo unknown
  elif [ -d "$_dt_root/.git" ]; then
    # A clone in the worktrees folder is not a card worktree and would get the main volume.
    # Only a proven "not in a -wt folder" (status 1) makes a main tree.
    _dt_in_folder=0
    dev_tree_in_worktrees_folder "$_dt_root" || _dt_in_folder=$?
    if [ "$_dt_in_folder" = 1 ]; then echo main; else echo unknown; fi
  elif [ -f "$_dt_root/.git" ]; then
    if dev_tree_main_of "$_dt_root" >/dev/null; then echo worktree; else echo unknown; fi
  elif [ -e "$_dt_root/.git" ]; then
    echo unknown
  else
    # A card worktree whose .git file was deleted: never fall back to the main volume.
    _dt_in_folder=0
    dev_tree_in_worktrees_folder "$_dt_root" || _dt_in_folder=$?
    if [ "$_dt_in_folder" = 1 ]; then echo none; else echo unknown; fi
  fi
}

dev_tree_family_main() {
  case "$(dev_tree_kind "$1")" in
    main) printf '%s\n' "$1" ;;
    worktree) dev_tree_main_of "$1" ;;
    *) return 1 ;;
  esac
}

dev_tree_within() {
  _dt_dir=$(dev_tree_canon "$1") || return 2
  while :; do
    [ "$_dt_dir" -ef "$2" ] && return 0
    [ "$_dt_dir" = / ] && return 1
    _dt_dir=$(dev_tree_canon "$_dt_dir/..") || return 2
  done
}

dev_tree_worktrees_dir() {
  printf '%s%s\n' "$1" "$DEV_TREE_WORKTREES_SUFFIX"
}

dev_tree_volume_for_name() {
  _dt_name=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')
  if [ -z "$_dt_name" ]; then
    echo "dev: worktree folder name '$1' has no letter or digit for a target volume name" >&2
    return 1
  fi
  printf '%s-%s\n' "$DEV_TREE_MAIN_VOLUME" "$_dt_name"
}

dev_tree_default_volume() {
  case "$(dev_tree_kind "$1")" in
    worktree) dev_tree_volume_for_name "$(basename "$1")" ;;
    unknown) echo "dev: the .git of $1 cannot classify as a main tree or a card worktree; ./dev will not guess the target volume" >&2; return 1 ;;
    *) printf '%s\n' "$DEV_TREE_MAIN_VOLUME" ;;
  esac
}

# A tree slot in the worktrees folder that cannot be classified (its .git was lost, is a symlink or
# cannot be read), and the worktrees folder itself, look like plain folders to the walk. A current
# directory in the folder of the card worktrees is accepted only inside this tree,
# compared by identity like everything else.
dev_tree_refuse_unclassified_slot() {
  _dt_slot_root=$1
  _dt_slot_folder=$(dev_tree_worktrees_dir "$2")
  [ -e "$_dt_slot_folder" ] || return 0
  _dt_slot_status=0
  dev_tree_within "$3" "$_dt_slot_folder" || _dt_slot_status=$?
  case $_dt_slot_status in
    1) return 0 ;;
    0) ;;
    *)
      echo "dev: cannot resolve the current directory $3 or a folder above it; refusing to run" >&2
      return 1 ;;
  esac
  _dt_slot_status=0
  dev_tree_within "$3" "$_dt_slot_root" || _dt_slot_status=$?
  [ "$_dt_slot_status" = 0 ] && return 0
  echo "dev: this ./dev belongs to the tree $_dt_slot_root, but the current directory $3 is in the worktrees folder $_dt_slot_folder and not in this tree (a worktree whose .git is lost or unreadable, or the folder itself); run the ./dev of the tree you are in" >&2
  return 1
}

dev_tree_refuse_foreign_cwd() {
  _dt_root=$1
  _dt_cwd=$2
  _dt_kind=$(dev_tree_kind "$_dt_root")
  case "$_dt_kind" in
    unknown) echo "dev: the .git of $_dt_root is neither a git directory nor a link to a worktree of a main tree (or this tree sits in a worktrees folder without being a worktree, or the folder around it cannot be resolved); ./dev cannot classify it and refuses to run (a foreign gitdir must not fall back to the main target volume)" >&2; return 1 ;;
    none) return 0 ;;
  esac
  _dt_root_main=$(dev_tree_family_main "$_dt_root") || return 1
  dev_tree_refuse_enclosing_family_tree "$_dt_root" "$_dt_root_main" "$_dt_cwd" || return 1
  dev_tree_refuse_unclassified_slot "$_dt_root" "$_dt_root_main" "$_dt_cwd"
}

# The walk: every tree enclosing the current directory (<cwd>), nearest first, up to /.
dev_tree_refuse_enclosing_family_tree() {
  _dt_root=$1
  _dt_root_main=$2
  _dt_cwd=$3
  # Every tree enclosing the current directory, nearest first, up to /. A nested repository
  # or an unclassifiable .git file does not end the walk. Only "no .git up to /"
  # (status 1) ends it with success; a folder that cannot be resolved (status 2) is a refusal,
  # never "no enclosing tree".
  _dt_walk=$_dt_cwd
  while :; do
    _dt_status=0
    _dt_tree=$(dev_tree_root_of "$_dt_walk") || _dt_status=$?
    case $_dt_status in
      0) ;;
      1) return 0 ;;
      *)
        echo "dev: cannot resolve the current directory $_dt_cwd or a folder above it (a name that ends in a newline, a folder that cannot be entered); refusing to run" >&2
        return 1 ;;
    esac
    [ "$_dt_tree" -ef "$_dt_root" ] && return 0
    if _dt_tree_main=$(dev_tree_family_main "$_dt_tree") && [ "$_dt_tree_main" -ef "$_dt_root_main" ]; then
      echo "dev: this ./dev belongs to the tree $_dt_root, but the current directory is in another tree ($_dt_tree); run the ./dev of the tree you are in" >&2
      return 1
    fi
    [ "$_dt_tree" = / ] && return 0
    _dt_walk=$(dev_tree_canon "$_dt_tree/..") || {
      echo "dev: cannot resolve the folder above $_dt_tree; refusing to run" >&2
      return 1
    }
  done
}

dev_tree_studio_link_targets() {
  _dt_root=$1
  [ "$(dev_tree_kind "$_dt_root")" = worktree ] || return 0
  _dt_main=$(dev_tree_main_of "$_dt_root") || return 1
  for _dt_path in $DEV_TREE_LINKED_STUDIO_PATHS; do
    [ -h "$_dt_root/$_dt_path" ] || continue
    _dt_target=$(readlink "$_dt_root/$_dt_path") || return 1
    case "$_dt_target" in
      /*) ;;
      *) echo "dev: tooling link $_dt_path -> $_dt_target is not a plain absolute path" >&2; return 1 ;;
    esac
    case "$_dt_target" in
      */./* | */../* | *//* | */. | */.. | */ | *:*)
        echo "dev: tooling link $_dt_path -> $_dt_target is not a plain absolute path" >&2
        return 1 ;;
    esac
    if [ ! -e "$_dt_target" ]; then
      echo "dev: tooling link $_dt_path -> $_dt_target does not exist, so the container could not read it" >&2
      return 1
    fi
    [ "$_dt_target" -ef "$_dt_main/$_dt_path" ] || {
      echo "dev: tooling link $_dt_path -> $_dt_target is not the $_dt_path of the main tree $_dt_main; refusing to mount it" >&2
      return 1
    }
    printf '%s\n' "$_dt_target"
  done
}

# The card tier's guard selector runs git inside the container (tools/dev/guards-select.sh). The .git
# file of a card worktree points at <main>/.git/worktrees/<name> by its host path, which does not exist
# in the container, so every git command there would fail and the selector would run every family.
# ./dev therefore mounts the main tree's .git read-only at that same host path, for a card
# worktree only: a main tree has its own .git inside /w. The path is printed only when it is plain
# (absolute, no dot segment, no colon, no newline) and a directory; otherwise git fails in the
# container and the selector fails closed (every family), which costs time and never coverage.
dev_tree_git_mount() {
  _dt_root=$1
  [ "$(dev_tree_kind "$_dt_root")" = worktree ] || return 0
  _dt_line=
  IFS= read -r _dt_line <"$_dt_root/.git" || [ -n "$_dt_line" ] || return 0
  case "$_dt_line" in
    "gitdir: "/*/.git/worktrees/*) ;;
    *) return 0 ;;
  esac
  _dt_common=${_dt_line#gitdir: }
  _dt_common=${_dt_common%/worktrees/*}
  case "$_dt_common" in
    */./* | */../* | *//* | */. | */.. | */ | *:*) return 0 ;;
  esac
  [ -d "$_dt_common" ] || return 0
  printf '%s\n' "$_dt_common"
}
