#!/usr/bin/python3

import os, argparse

# -----
parser = argparse.ArgumentParser()
parser.add_argument('-subnetid', type=int)
parser.add_argument('--boot', action='store_true',
                    help='only add routes; used by the boot-time init service')
args = parser.parse_args()

# -----

for subnet in range(10):
    if subnet == args.subnetid:
        continue

    os.system('route add -net 192.168.{remote_subnet}.0/24 gw 192.168.{local_subnet}.10'.format(remote_subnet=subnet, local_subnet=args.subnetid))

if args.boot:
    raise SystemExit(0)

# Plain `route add` is not persistent on Ubuntu 14.04, so register a sysvinit
# service that re-adds the routes at every boot (once eth1 has its lab IP).
initscript = '/etc/init.d/nasim-net'
script = '''#!/bin/sh
### BEGIN INIT INFO
# Provides:          nasim-net
# Required-Start:    $network $remote_fs
# Required-Stop:     $network $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: NASimEmu inter-subnet routes
### END INIT INFO
case "$1" in
  start)
    for i in $(seq 1 30); do ip -4 addr show eth1 2>/dev/null | grep -q "inet 192.168.{sid}\\." && break; sleep 1; done
    python3 /vagrant/linux-setup-network.py -subnetid {sid} --boot || true
    ;;
  stop) : ;;
  *) echo "Usage: $0 {{start|stop}}"; exit 1 ;;
esac
exit 0
'''.format(sid=args.subnetid)

try:
    with open(initscript, 'w') as f:
        f.write(script)
    os.chmod(initscript, 0o755)
    os.system('update-rc.d nasim-net defaults >/dev/null 2>&1')
except PermissionError:
    pass
