#!/bin/bash
# Stop and remove the Exim daemon, so the process is absent on hosts that are
# not meant to expose the CVE-2019-10149 privesc.
echo "Disabling Exim"

# Remove the boot-persistence service and stop the CVE daemon.
if [ -f /etc/init.d/nasim-exim-cve ]; then
    /etc/init.d/nasim-exim-cve stop 2>/dev/null || true
    update-rc.d -f nasim-exim-cve remove >/dev/null 2>&1 || true
    rm -f /etc/init.d/nasim-exim-cve
fi
[ -f /var/run/exim-cve.pid ] && kill "$(cat /var/run/exim-cve.pid)" 2>/dev/null || true
rm -f /var/run/exim-cve.pid

# Restore the stock exim4 MTA that up-exim.sh disabled at boot.
update-rc.d exim4 enable >/dev/null 2>&1 || true

# Close the SMTP hole that up-exim.sh opened, rebuilding the live ruleset.
if [ -f /etc/iptables.d/1_exim ]; then
    rm -f /etc/iptables.d/1_exim
    /usr/sbin/rebuild-iptables 2>/dev/null || true
fi

rm -rf /opt/exim /var/spool/exim-cve /var/log/exim-cve
