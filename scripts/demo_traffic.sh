#!/bin/bash
sites="google.com wikipedia.org github.com example.com python.org stackoverflow.com namal.edu.pk"
echo "Generating normal traffic... press Ctrl+C to stop"
while true; do
  for s in $sites; do
    dig +short $s > /dev/null
    curl -s -o /dev/null http://$s
    curl -s -o /dev/null https://$s
    ping -c 2 $s > /dev/null
    sleep 1
  done
done
