#!/bin/bash
# Stop and remove the outdated Apport, so the process is absent on hosts that are
# not meant to expose the CVE-2015-1318 privesc.
echo "Disabling Apport"
service apport stop 2>/dev/null || /etc/init.d/apport stop 2>/dev/null || true
[ -f /etc/default/apport ] && sed -i 's/^enabled=.*/enabled=0/' /etc/default/apport 2>/dev/null || true
apt-mark unhold apport python3-apport python3-problem-report 2>/dev/null || true
export DEBIAN_FRONTEND=noninteractive
apt-get remove -y apport 2>/dev/null || true
# Removing the package does not reset the live core_pattern until reboot, so
# clear it now -- process_scan treats a core_pattern without "apport" as absent.
sysctl -w kernel.core_pattern=core 2>/dev/null || echo core > /proc/sys/kernel/core_pattern 2>/dev/null || true
