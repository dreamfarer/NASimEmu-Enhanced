#!/bin/bash
# Stop and remove the Exim daemon, so the process is absent on hosts that are
# not meant to expose the CVE-2019-10149 privesc.
echo "Disabling Exim"
[ -f /var/run/exim-cve.pid ] && kill "$(cat /var/run/exim-cve.pid)" 2>/dev/null || true
rm -f /var/run/exim-cve.pid
rm -rf /opt/exim /var/spool/exim-cve /var/log/exim-cve
