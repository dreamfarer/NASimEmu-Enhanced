echo "Enabling docker daemon"
service docker start

# The local docker-socket privesc (exploit/linux/local/docker_daemon_privilege_escalation)
# runs from the foothold session's user. Web exploits land as www-data, so grant
# www-data (and vagrant) docker-group access and restart apache2 so freshly spawned
# web shells inherit the new group. NOTE: user<->socket-access detail is unverified
# on the VM and may need adjustment (e.g. the exact session user or a socket ACL).
usermod -aG docker www-data
usermod -aG docker vagrant
service apache2 restart 2>/dev/null || true
