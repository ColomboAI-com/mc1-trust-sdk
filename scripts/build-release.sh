#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="$root/release-dist"
mkdir "$output"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT

cd "$root"
cmp LICENSE python/LICENSE
cmp LICENSE typescript/LICENSE
python_version="$(python -c 'import tomllib; print(tomllib.load(open("python/pyproject.toml", "rb"))["project"]["version"])')"
node_version="$(node -p "require('./typescript/package.json').version")"
[[ "$python_version" == "$node_version" ]]
export SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)"

python -m venv "$scratch/build"
"$scratch/build/bin/python" -m pip install --disable-pip-version-check 'setuptools==84.2.1'
"$scratch/build/bin/python" -m pip wheel --disable-pip-version-check --no-deps --no-build-isolation --wheel-dir "$output" ./python
wheel="mc1_trust-$python_version-py3-none-any.whl"
unzip -p "$output/$wheel" '*/licenses/LICENSE' | cmp LICENSE -
python -m venv "$scratch/python"
"$scratch/python/bin/python" -m pip install --no-index --no-deps "$output/$wheel"
"$scratch/python/bin/python" -m unittest discover -s python/tests
"$scratch/python/bin/mc1" trust check --file examples/aats.json

cd "$root/typescript"
npm ci --ignore-scripts --no-audit --no-fund
npm audit --audit-level=high
npm test
archive="$(npm pack --silent --pack-destination "$output")"
[[ "$archive" == "mc1-trust-$node_version.tgz" ]]
tar -xOf "$output/$archive" package/LICENSE | cmp LICENSE -
mkdir "$scratch/consumer"
cd "$scratch/consumer"
npm install --offline --ignore-scripts --no-audit --no-fund "$output/$archive"
node --input-type=module -e 'import { TrustClient } from "@mc1/trust"; if (typeof TrustClient !== "function") process.exit(1);'

mkdir "$scratch/wheel"
unzip -q "$output/$wheel" -d "$scratch/wheel"
syft_image=anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
docker run --rm --network none -e SYFT_CHECK_FOR_APP_UPDATE=false \
  --mount "type=bind,source=$scratch/wheel,target=/package,readonly" \
  "$syft_image" scan dir:/package -o spdx-json > "$output/python.spdx.json"
docker run --rm --network none -e SYFT_CHECK_FOR_APP_UPDATE=false \
  --mount "type=bind,source=$scratch/consumer,target=/package,readonly" \
  "$syft_image" scan dir:/package -o spdx-json > "$output/typescript.spdx.json"
jq -e --arg version "$python_version" '.packages | any(.name == "mc1-trust" and .versionInfo == $version)' "$output/python.spdx.json" > /dev/null
jq -e --arg version "$node_version" '.packages | any(.name == "@mc1/trust" and .versionInfo == $version)' "$output/typescript.spdx.json" > /dev/null

cd "$output"
sha256sum "$wheel" "$archive" python.spdx.json typescript.spdx.json > SHA256SUMS
sha256sum -c SHA256SUMS
