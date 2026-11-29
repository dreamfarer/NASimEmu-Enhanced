echo "Disabling docker daemon"
service docker stop 2>/dev/null || true
gpasswd -d www-data docker 2>/dev/null || true
gpasswd -d vagrant docker 2>/dev/null || true
