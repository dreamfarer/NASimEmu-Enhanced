

param (
    [string]$subnetid = '0'
)


# One summarising persistent route reaches every other 192.168.x.0/24 subnet
# via the router's leg in this subnet (192.168.<subnetid>.10). The
# directly-connected /24 stays more specific and keeps winning locally.
# Idempotent: delete any prior entry before (re-)adding, so re-provisioning
# does not error with "The object already exists" or pile up duplicate routes.
route DELETE "192.168.0.0" 2>$null | Out-Null
route -p ADD "192.168.0.0" MASK "255.255.0.0" "192.168.$subnetid.10"

# allow 4444 port (for bind payloads), ping & enable firewall. Delete any
# existing rule of the same name first so re-provisioning does not create
# duplicate firewall rules.
Write-Host "Enabling firewall"
netsh advfirewall firewall delete rule name="Open Port 4444" 2>$null | Out-Null
netsh advfirewall firewall add rule name="Open Port 4444" dir=in action=allow protocol=TCP localport=4444
netsh advfirewall firewall delete rule name="ICMP Allow incoming V4 echo request" 2>$null | Out-Null
netsh advfirewall firewall add rule name="ICMP Allow incoming V4 echo request" protocol=icmpv4:8,any dir=in action=allow
netsh advfirewall set allprofiles state on
