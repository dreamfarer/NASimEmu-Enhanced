#!/bin/bash

disable_everything()
{
  echo "Disabling all process-gated privesc daemons"

  /vagrant/linux-up-down-script/down-exim.sh
}

exim_service()
{
  /vagrant/linux-up-down-script/up-exim.sh
}

disable_everything

for option in "$@"
do
  case $option in
    "exim_linux_service")
      exim_service
      ;;
    *)
      >&2 echo "Unknown arg : $option"
      ;;
  esac
done
