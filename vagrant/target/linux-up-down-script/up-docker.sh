echo "Enabling docker daemon"
service docker start
usermod -aG docker www-data
usermod -aG docker vagrant
service apache2 restart 2>/dev/null || true