#!/usr/bin/env bash
# Copies the shared app files into extension/ and zips it. Run from the repo root.
set -euo pipefail
cd "$(dirname "$0")/.."
cp index.html app.css core.js app.js icon.svg manifest.webmanifest icon-192.png extension/
echo "{\"build\":$(sed -nE 's/^const APP_BUILD = ([0-9]+);.*/\1/p' core.js)}" > version.json
mkdir -p extension/fonts extension/lib && cp fonts/*.woff2 extension/fonts/ && cp lib/*.js lib/*.txt extension/lib/
mkdir -p extension/icons
rm -f nandnest-extension.zip
(cd extension && zip -qr ../nandnest-extension.zip . -x '.*')
echo "Built extension/ and nandnest-extension.zip"
