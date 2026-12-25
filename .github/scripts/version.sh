#!/usr/bin/env bash
# Prints the version for a build at this moment: the UTC date and time as YYYY.MMDD.HHMMSS. No part starts with
# a zero, because SemVer doesn't allow that.
# Usage: version.sh [seconds since 1970, instead of now]
set -euo pipefail

read -r year day time < <(date --utc --date "@${1:-$(date +%s)}" '+%Y %m%d %H%M%S')
echo "$year.$((10#$day)).$((10#$time))"
