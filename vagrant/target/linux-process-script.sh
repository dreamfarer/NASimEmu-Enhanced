#!/bin/bash

disable_everything()
{
  echo "Disabling all processes"

  /vagrant/linux-up-down-script/down-docker.sh
}

docker_daemon()
{
  /vagrant/linux-up-down-script/up-docker.sh
}

disable_everything

for option in "$@"
do
  case $option in
    "docker_linux_daemon")
      docker_daemon
      ;;
    *)
      >&2 echo "Unknown arg : $option"
      ;;
  esac
done
