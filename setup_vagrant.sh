#!/bin/bash

if [[ $# -lt 1 || $# -gt 2 ]] ; then
    echo 'Use: setup_vagrant.sh <path_to_scenario.yaml> [seed]'
    echo '  seed: optional integer; pass it to render a reproducible lab,'
    echo '        omit it for a fresh random draw.'
    exit 1
fi

SCENARIO=$1

SEED_ARG=()
if [[ $# -eq 2 ]] ; then
    SEED_ARG=(--seed "$2")
fi

python3 -m nasimemu_enhanced.emulation.vagrant_gen "$SCENARIO" \
    --manifest vagrant/lab.yml --routeros vagrant/firewall.rsc "${SEED_ARG[@]}"
