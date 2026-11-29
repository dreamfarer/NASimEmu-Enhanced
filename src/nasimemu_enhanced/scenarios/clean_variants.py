"""Generate clean, process-gated eval scenarios from the baseline mirrors.

The baseline scenarios in ``baseline_scenarios/`` are kept byte-identical to
upstream NASimEmu and ship an ungated ``pe_kernel`` privilege escalation: it
grants root on any linux host regardless of process, i.e. a skeleton key that
lets an agent cheat its way to root. This tool writes the clean scenario (same
name, by default into ``scenarios/``) in which ``pe_kernel`` is replaced by two
process-gated privescs:

* ``pe_docker`` (linux), gated by the ``docker_linux_daemon`` process, and
* ``pe_service_permissions`` (windows), gated by ``misconfiguredsvc_windows_system``.

The baseline file is left untouched so it keeps serving as the upstream-parity
fixture. The transform is a plain text edit (no YAML round-trip) to preserve the
custom scenario syntax, comments and formatting. Processes are declared plainly
(like services, no ``~`` filler); ``skew_dist`` tolerates an OS with no eligible
process, so each host simply runs the process declared for its OS.

Run it as::

    python -m nasimemu_enhanced.scenarios.clean_variants --out-dir scenarios baseline_scenarios/*.v2.yaml
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re

PROC_OLD = "processes:\n  - ~\n"
PROC_NEW = "processes:\n  - docker_linux_daemon\n  - misconfiguredsvc_windows_system\n"

# the ungated kernel privesc block, capturing its prob/cost so the gated ones match
PE_KERNEL_RE = re.compile(
    r"  pe_kernel:\n"
    r"    process: ~\n"
    r"    os: linux\n"
    r"    prob: (?P<prob>\S+)\n"
    r"    cost: (?P<cost>\S+)\n"
    r"    access: root\n"
)

HEADER = (
    "# Clean, process-gated eval scenario, generated from baseline_scenarios/{src} by\n"
    "# `python -m nasimemu_enhanced.scenarios.clean_variants --out-dir scenarios baseline_scenarios/{src}`.\n"
    "# The ungated kernel privesc is replaced by process-gated privescs:\n"
    "# pe_docker (linux, gated by docker_linux_daemon) and pe_service_permissions\n"
    "# (windows, gated by misconfiguredsvc_windows_system), so the agent cannot cheat\n"
    "# its way to root. The upstream-identical source stays in baseline_scenarios/ as\n"
    "# the parity fixture.\n"
)


def make_clean(text: str, src_name: str) -> str:
    """Return the clean-scenario text for a baseline scenario's contents."""
    if PROC_OLD not in text:
        raise ValueError(f"{src_name}: expected a single `processes:\\n  - ~` block")
    match = PE_KERNEL_RE.search(text)
    if match is None:
        raise ValueError(f"{src_name}: expected a `pe_kernel` block with `process: ~`")

    prob, cost = match.group("prob"), match.group("cost")
    pe_new = (
        f"  pe_docker:\n"
        f"    process: docker_linux_daemon\n"
        f"    os: linux\n"
        f"    prob: {prob}\n"
        f"    cost: {cost}\n"
        f"    access: root\n"
        f"  pe_service_permissions:\n"
        f"    process: misconfiguredsvc_windows_system\n"
        f"    os: windows\n"
        f"    prob: {prob}\n"
        f"    cost: {cost}\n"
        f"    access: root\n"
    )

    text = text.replace(PROC_OLD, PROC_NEW)
    text = PE_KERNEL_RE.sub(pe_new, text, count=1)
    return HEADER.format(src=src_name) + text


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "sources", nargs="+",
        help="baseline scenario .v2.yaml files (must contain pe_kernel), e.g. baseline_scenarios/*.v2.yaml",
    )
    parser.add_argument(
        "--out-dir", type=Path, default=None,
        help="directory to write the clean scenarios into (default: alongside each source)",
    )
    args = parser.parse_args(argv)

    for source in args.sources:
        src = Path(source)
        out_dir = args.out_dir if args.out_dir is not None else src.parent
        dst = out_dir / src.name
        dst.write_text(make_clean(src.read_text(), src.name))
        print(f"wrote {dst}")


if __name__ == "__main__":
    main()
