#!/bin/sh
# Minimal CLI + FPM example. Match configure flags and libraries to the target before use.
set -eu
test "$#" -eq 2
test -n "$SOURCE_DATE_EPOCH"
printf '%s  php.tar.xz\n' "$(cat php.sha256)" | sha256sum -c -
mkdir php-src
tar -xJf php.tar.xz --strip-components=1 -C php-src
(
    cd php-src
    patch --batch --forward --fuzz=0 -p1 < ../fix.patch
    ./configure --quiet --disable-all --disable-phpdbg --disable-cgi \
        --enable-cli --enable-fpm --without-pear --without-pcre-jit
    make -s -j4
)
mkdir -p "$(dirname "$1")" "$(dirname "$2")"
strip -o "$1" php-src/sapi/cli/php
strip -o "$2" php-src/sapi/fpm/php-fpm
chmod 755 "$1" "$2"
