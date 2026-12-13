:put "Bootstrapping router"

# find the correct eth3 interface
# -------------------------------
#/import vagrant_provision_mac_addr.rsc
:global vmNICMACs
# vmNICMACs array is zero-based
:local eth3MACaddr [:pick $vmNICMACs 2]
:local eth3name [/interface ethernet get [find mac-address="$eth3MACaddr"] name]

# initialize the networks
# -------------------------------
# Idempotent: clear any addresses we previously put on this interface, then add
# them fresh. Re-importing this script (e.g. `vagrant up --provision`) would
# otherwise abort with "failure: address already exists".
:foreach a in=[/ip address find interface=$eth3name] do={ /ip address remove $a }
:for i from=0 to=10 do={
    /ip address add address=("192.168." . [:tostr $i] . ".10/24") interface=$eth3name
}

:put "This is the new configuration:"
/ip address print


# initialize firewall
# -------------------------------
# Idempotent: flush the static filter rules first so this script, firewall.rsc
# and bootstrap-after-firewall.rsc rebuild a clean rule set on every
# (re-)provision instead of appending duplicates. Only non-dynamic rules are
# removed -- RouterOS refuses to remove dynamic rules, and doing so would abort
# the import. Management/SSH runs over the NAT interface, so this is safe.
:local fwrules [/ip firewall filter find dynamic=no]
:if ([:len $fwrules] > 0) do={ /ip firewall filter remove $fwrules }

# no ICMP from the router itself
/ip firewall filter add chain=output action=drop protocol=icmp

# allow established connections
/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related
/ip firewall filter add chain=forward action=accept connection-state=established,related
