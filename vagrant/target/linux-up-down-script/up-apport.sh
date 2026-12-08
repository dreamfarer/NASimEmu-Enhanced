#!/bin/bash
# Install an outdated, unpatched Apport vulnerable to CVE-2015-1318: Apport's
# crash-forwarding did not enter the crashing process's namespaces before
# reading its crash report, so a local user could coerce it into executing code
# as root. Ubuntu 14.04 shipped the vulnerable Apport (2.14.1-0ubuntu3); the fix
# arrived later in 2.14.1-0ubuntu3.7 (USN-2574-1). This is a pure version
# vulnerability -- nothing is misconfigured, the host is simply not patched.
#
# Apport is not preinstalled on the metasploitable3-ub1404 box, so we install it
# from the stock trusty archive and pin the whole Apport stack to the vulnerable
# 2.14.1-0ubuntu3 base (apt otherwise pulls the patched ...3.29 python libraries
# as dependencies). The Metasploit module exploited by the emulation is
# exploit/linux/local/apport_abrt_chroot_priv_esc.
set -e

APPORT_VERSION="${APPORT_VERSION:-2.14.1-0ubuntu3}"

echo "Installing outdated Apport ${APPORT_VERSION} (CVE-2015-1318)"

export DEBIAN_FRONTEND=noninteractive
apt-get update || true

# Fetch the exact vulnerable .debs for the whole Apport stack from the archive
# pool and install them directly. We pin all three packages because apt would
# otherwise pull the patched ...3.29 python libraries as dependencies, and we
# install by .deb rather than `apt-get install pkg=version` because trusty's apt
# predates --allow-downgrades and the release pocket is deprioritised.
cd /tmp
for pkg in python3-problem-report python3-apport apport; do
  deb="${pkg}_${APPORT_VERSION}_all.deb"
  rm -f "${deb}"
  wget -q "http://us.archive.ubuntu.com/ubuntu/pool/main/a/apport/${deb}" \
    || wget -q "http://old-releases.ubuntu.com/ubuntu/pool/main/a/apport/${deb}"
done
dpkg -i "python3-problem-report_${APPORT_VERSION}_all.deb" \
        "python3-apport_${APPORT_VERSION}_all.deb" \
        "apport_${APPORT_VERSION}_all.deb" || true

# Hold the stack so unattended upgrades do not patch the CVE away, then let apt
# pull any remaining dependencies without disturbing the held base versions.
apt-mark hold apport python3-apport python3-problem-report 2>/dev/null || true
apt-get install -y -f || true

# Enable the crash handler so it registers itself in kernel.core_pattern, which
# is both what the exploit needs and the per-host signal process_scan reads.
if [ -f /etc/default/apport ]; then
  sed -i 's/^enabled=.*/enabled=1/' /etc/default/apport
else
  echo "enabled=1" > /etc/default/apport
fi
service apport start 2>/dev/null || /etc/init.d/apport start 2>/dev/null || true

echo "Apport installed: $(dpkg-query -W -f='${Version}' apport 2>/dev/null)"
echo "core_pattern: $(cat /proc/sys/kernel/core_pattern)"
