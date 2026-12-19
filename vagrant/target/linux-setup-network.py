#!/usr/bin/python3

import os, argparse

# -----
parser = argparse.ArgumentParser()
parser.add_argument('-subnetid', type=int)
parser.add_argument('--boot', action='store_true',
                    help='accepted for backward compatibility with an older '
                         'boot-time init service; behaviour is identical')
args = parser.parse_args()

# -----

# One summarising route reaches every other 192.168.x.0/24 subnet via the
# router's leg in this subnet (192.168.<subnetid>.10). This matters most for
# the return path: a target must reach the attacker's subnet or its replies are
# lost. The directly-connected /24 stays more specific and keeps winning
# locally.
route = 'ip route replace 192.168.0.0/16 via 192.168.{local}.10 dev eth1'.format(
    local=args.subnetid)

# Add it now.
os.system(route)

# Persist it. This target box is Ubuntu 14.04 (Upstart, no systemd), so the
# attacker's systemd oneshot is not available here; the ifupdown if-up.d hook
# is the right mechanism. `vagrant up` rewrites and re-applies the eth1 stanza
# (ifdown/ifup eth1) after any boot-time service has already run, flushing
# manually-added routes, and the Vagrant provisioner that runs this script only
# fires on the first `up`. An if-up.d hook re-adds the route on every `ifup
# eth1`, so it survives reboots and `vagrant up` alike.
hook = '/etc/network/if-up.d/nasim-routes'
body = ['#!/bin/sh', '[ "$IFACE" = "eth1" ] || exit 0', route + ' || true', 'exit 0']
try:
    with open(hook, 'w') as f:
        f.write('\n'.join(body) + '\n')
    os.chmod(hook, 0o755)
except PermissionError:
    pass
