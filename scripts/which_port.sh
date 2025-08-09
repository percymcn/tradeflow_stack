#!/usr/bin/env bash
set -euo pipefail
# print the randomly assigned host port for internal 5002
docker compose port api 5002
