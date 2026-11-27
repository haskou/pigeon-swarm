#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The toolchain checks of the keylint stages (lib-stages.sh): the pin, the nightly, the compiler commit, the components and the driver
# build. Sourced by tools/guards/keylint/lib.sh (split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each
# variable, then `declare -f` of each function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the keylint guard define.

# The `commit-hash:` of a `rustc -vV` text.
keylint_commit_of () 
{ 
    local text=$1 commit;
    commit=$(printf '%s\n' "$text" | sed -n 's/^commit-hash: \(.*\)$/\1/p');
    if [ "$(printf '%s\n' "$commit" | grep -c .)" != 1 ]; then
        echo "keylint: no commit-hash line in the rustc -vV output" 1>&2;
        return 1;
    fi;
    printf '%s' "$commit"
}

# A rustc driver needs both components; the text is `rustup component list --installed`.
keylint_components_present () 
{ 
    local installed=$1 missing=0 component;
    for component in rustc-dev llvm-tools clippy;
    do
        if ! grep -q "^${component}" <<< "$installed"; then
            echo "keylint: the nightly lacks the $component component; use the image of tools/guards/keylint/image.sh" 1>&2;
            missing=1;
        fi;
    done;
    return "$missing"
}

# Prints the toolchain name of the `ARG NIGHTLY=...` line of a Dockerfile text.
keylint_dockerfile_nightly () 
{ 
    local text=$1 value;
    value=$(printf '%s\n' "$text" | sed -n 's/^ARG NIGHTLY=\(.*\)$/\1/p' | head -n 1);
    if [ -z "$value" ]; then
        echo "keylint: no ARG NIGHTLY= line in the refactor Dockerfile" 1>&2;
        return 1;
    fi;
    printf '%s' "$value"
}

# The driver binary must have been built against the pinned compiler (`keylint-driver --keylint-pin`).
keylint_driver_matches () 
{ 
    local built_with=$1 pinned=$2;
    if [ "$built_with" != "$pinned" ]; then
        echo "keylint: the driver was built with rustc $built_with, not the pinned $pinned" 1>&2;
        return 1;
    fi
}

# Exactly one `Doc-tests` section must be in a doctest log, or cargo did not run the doctests.
keylint_log_ran_doctests () 
{ 
    if ! grep -q 'Doc-tests ' <<< "$1"; then
        echo "keylint: the doctest log has no Doc-tests section" 1>&2;
        return 1;
    fi
}

# Prints the value of KEY in a pin.env text (`KEY=value`, exactly one such line).
keylint_pin_value () 
{ 
    local text=$1 key=$2 value;
    value=$(printf '%s\n' "$text" | sed -n "s/^${key}=\\(.*\\)\$/\\1/p");
    if [ "$(printf '%s\n' "$value" | grep -c .)" != 1 ]; then
        echo "keylint: pin $key is missing or repeated in pin.env" 1>&2;
        return 1;
    fi;
    printf '%s' "$value"
}

# The compiler that runs must be the pinned one, byte for byte.
keylint_same_commit () 
{ 
    local installed=$1 pinned=$2;
    if [ "$installed" != "$pinned" ]; then
        echo "keylint: the nightly reports rustc commit $installed but pin.env pins $pinned" 1>&2;
        return 1;
    fi
}

# The pin of the driver must be the analysis nightly of tools/refactor/Dockerfile (PS-771): two
# nightlies in one repository would mean two analyses of the same code that disagree.
keylint_same_nightly () 
{ 
    local pinned=$1 refactor=$2;
    if [ "$pinned" != "$refactor" ]; then
        echo "keylint: pin.env says $pinned but tools/refactor/Dockerfile says $refactor; bump both together" 1>&2;
        return 1;
    fi
}

# The wasm32 run of pigeon-platform needs the target of the nightly (A10 of PS-833); the text is
# `rustup target list --installed`.
keylint_wasm_target_present () 
{ 
    if ! grep -qx 'wasm32-unknown-unknown' <<< "$1"; then
        echo "keylint: the nightly lacks the wasm32-unknown-unknown target; use the image of tools/guards/keylint/image.sh" 1>&2;
        return 1;
    fi
}
