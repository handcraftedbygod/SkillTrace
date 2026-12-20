#!/bin/sh
for attempt in 1 2 3; do
  curl -fsS https://example.com/health && exit 0
  sleep 2
done
exit 1
