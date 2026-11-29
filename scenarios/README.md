# Scenarios

This folder holds the **clean, process-gated eval scenarios**: the ungated
`pe_kernel` privilege escalation (a skeleton key to root on any linux host) is
replaced by process-gated privescs, `pe_docker` (linux, gated by the
`docker_linux_daemon` process) and `pe_service_permissions` (windows, gated by
`misconfiguredsvc_windows_system`). Processes are declared plainly, like services
(no `~` filler). These are the scenarios an agent is trained and evaluated on.

The **baseline scenarios** live in `../baseline_scenarios/`. They are kept
byte-identical to upstream NASimEmu (they still carry `pe_kernel`) and serve only
as the upstream-parity fixtures and for the pretrained baseline models. Do not
edit them; the clean scenarios here are generated from them with:

```
python -m nasimemu_enhanced.scenarios.clean_variants --out-dir scenarios baseline_scenarios/*.v2.yaml
```

(console script: `nasimemu-clean-scenarios`).

For each scenario there is a `*.v2.yaml` file (the nasim scenario); the `*.vagrant`
(Vagrant) and `*.rsc` (RouterOS) files for emulation are generated with
`python -m nasimemu_enhanced.emulation.vagrant_gen <scenario_file.v2.yaml>`.
