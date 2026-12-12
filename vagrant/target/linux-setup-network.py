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

remotes = [s for s in range(10) if s != args.subnetid]

# Add the inter-subnet routes now (reach every other subnet via this subnet's
# router interface, 192.168.<subnetid>.10). This matters most for the return
# path: a target must reach the attacker's subnet or its replies are lost.
for subnet in remotes:
    os.system('ip route replace 192.168.{remote}.0/24 via 192.168.{local}.10 dev eth1'.format(
        remote=subnet, local=args.subnetid))

# Persist them. `vagrant up` rewrites and re-applies the eth1 stanza
# (ifdown/ifup eth1) after any boot-time service has already run, flushing
# manually-added routes, and the Vagrant provisioner that runs this script only
# fires on the first `up`. An if-up.d hook re-adds the routes on every `ifup
# eth1`, so they survive reboots and `vagrant up` alike.
hook = '/etc/network/if-up.d/nasim-routes'
body = ['#!/bin/sh', '[ "$IFACE" = "eth1" ] || exit 0']
body += ['ip route replace 192.168.{remote}.0/24 via 192.168.{local}.10 dev eth1 || true'.format(
    remote=s, local=args.subnetid) for s in remotes]
body.append('exit 0')
try:
    with open(hook, 'w') as f:
        f.write('\n'.join(body) + '\n')
    os.chmod(hook, 0o755)
except PermissionError:
    pass
