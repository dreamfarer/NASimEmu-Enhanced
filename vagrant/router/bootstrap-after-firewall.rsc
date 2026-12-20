/ip firewall filter add chain=forward action=drop log=yes log-prefix=denied

# /ip firewall filter add chain=forward action=accept protocol=icmp src-address=192.168.0.0/16 dst-address=192.168.0.0/16
# /ip firewall filter add chain=forward action=drop connection-state=invalid log=yes log-prefix=invalid

:put "Firewall configuration:"
/ip firewall filter print

# Clear stale runtime connection tracking left by rebuilding the firewall on a
# *live* router (a `vagrant up --provision`). Without this, inter-subnet
# connections that were fasttracked under the old rules keep bypassing the
# freshly rebuilt rule set and traffic stalls until the router is rebooted.
# Scoped to the 192.168.x lab subnets so the VirtualBox-NAT management/SSH
# connection (10.0.2.x) is never dropped; guarded so it is a no-op on a clean
# boot where no such connections exist yet.
:local conns [/ip firewall connection find where src-address~"192.168" or dst-address~"192.168"]
:if ([:len $conns] > 0) do={ /ip firewall connection remove $conns }