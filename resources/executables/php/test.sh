#!/bin/sh
# Extend this smoke test with regression and extension checks for the target runtime.
set -eu
test "$#" -eq 2
version="$(cat expected-version)"
test -n "$version"
test "$("$1" -n -r 'echo PHP_VERSION;')" = "$version"
"$2" -n -v | grep -F "PHP $version (fpm-fcgi)"
test "$("$1" -n -r 'echo 6 * 7;')" = 42
