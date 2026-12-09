#!/bin/sh
# SPDX-License-Identifier: MIT

set -eu

TEST_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
SBOM_DIR=$TEST_DIR/../src/opkg-create-sbom
SBOM=$SBOM_DIR/opkg-create-sbom
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM
OPKG_CONFIG_FILE=
OPKG_CONFIG_DIR=$TMP_DIR/config
OPKG_LISTS_DIR=$TMP_DIR/lists
OPKG_ORIGIN_FILE=
OPKG_SUPPLIER='Ignored legacy supplier'
export OPKG_CONFIG_FILE OPKG_CONFIG_DIR OPKG_LISTS_DIR OPKG_ORIGIN_FILE OPKG_SUPPLIER

cat > "$TMP_DIR/status" <<'EOF'
Package: zeta
Version: 1.0
Architecture: arm
Status: install ok installed
Description: quote " and slash \
 continuation text
License: MIT
SHA256sum: ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789
MD5sum: ABCDEF0123456789ABCDEF0123456789
Copyright: Copyright 2024 "Upstream" \ Contributors
 Copyright 2025 Another Contributor
Maintainer: Test Maintainer
Depends:

Package: alpha
Version: 2.0
Architecture: all
Status: install user unpacked
Description: an unconfigured package
Depends: zeta (>= 1.0), missing | zeta, virtual-api, multiarch, removed, config-only,
 zeta | half-installed, shared-api, alpha
Pre-Depends: half-installed, zeta
Provides: shared-api

Package: half-installed
Version: 3
Architecture: arm
Status: install user half-installed
Copyright:
Provides: shared-api

Package: half-configured
Version: 4
Architecture: arm
Status: install user half-configured
MD5sum: invalid
Copyright:
Provides: virtual-api (= 4), virtual-api

Package: post-install-failed
Version: 5
Architecture: arm
Status: install user post-inst-failed

Package: control-license
Version: 6
Architecture: arm
Status: install ok installed
MD5sum: 1234
Copyright:

Package: multiarch
Version: 1
Architecture: arm
Status: install ok installed

Package: multiarch
Version: 1
Architecture: all
Status: install ok installed

Package: removed
Version: 1
Architecture: arm
Status: deinstall ok not-installed

Package: config-only
Version: 1
Architecture: arm
Status: deinstall ok config-files
EOF

mkdir "$TMP_DIR/info"
cat > "$TMP_DIR/info/zeta.control" <<'EOF'
Package: zeta
Version: 1.0
Architecture: arm
License: Apache-2.0
SHA256sum: 6666666666666666666666666666666666666666666666666666666666666666
MD5Sum: 66666666666666666666666666666666
Copyright: Copyright 2023 Ignored Control Notice
Depends: alpha
EOF
cat > "$TMP_DIR/info/control-license.control" <<'EOF'
Package: control-license
Version: 6
Architecture: arm
License: BSD-3-Clause & Firmware-i915
SHA256sum: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
MD5Sum: 0123456789ABCDEF0123456789ABCDEF
Copyright: Copyright 2022 Control Contributors
 Copyright 2023 Additional Contributors
Depends: half-configured
EOF
cat > "$TMP_DIR/info/half-configured.control" <<'EOF'
Package: half-configured
Version: 4
Architecture: arm
EOF
printf 'Copyright: \t \n' >> "$TMP_DIR/info/half-configured.control"
cat > "$TMP_DIR/info/post-install-failed.control" <<'EOF'
Package: post-install-failed
Version: different-version
Architecture: arm
MD5sum: 44444444444444444444444444444444
Copyright: Copyright 2024 Wrong Version Contributors
EOF
cat > "$TMP_DIR/info/multiarch.control" <<'EOF'
Package: multiarch
Version: 1
Architecture: arm
Copyright: Copyright 2024 ARM Contributors
EOF

mkdir "$TMP_DIR/bin"
cat > "$TMP_DIR/bin/opkg" <<EOF
#!/bin/sh
touch "$TMP_DIR/opkg-was-called"
EOF
chmod +x "$TMP_DIR/bin/opkg"

OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info PATH=$TMP_DIR/bin:$PATH \
	"$SBOM" --format=spdx > "$TMP_DIR/output"

python3 - "$TMP_DIR/output" <<'PY'
import json
import sys
from urllib.parse import quote

try:
	with open(sys.argv[1], encoding="utf-8") as source:
		document = json.load(source)
except json.JSONDecodeError as error:
	with open(sys.argv[1], encoding="utf-8") as source:
		lines = source.readlines()
	start = max(0, error.lineno - 3)
	end = min(len(lines), error.lineno + 2)
	print("\n".join(lines[start:end]), file=sys.stderr)
	raise

assert document["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
graph = document["@graph"]
packages = [element for element in graph if element.get("type") == "software_Package"]
assert len(packages) == 8, len(packages)
hashes = {item["name"]: item["verifiedUsing"] for item in packages if "verifiedUsing" in item}
assert set(hashes) == {"zeta", "control-license"}, hashes
assert hashes["zeta"][0]["hashValue"] == "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
assert hashes["control-license"][0]["hashValue"] == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
for methods in hashes.values():
	assert len(methods) == 2
	assert [method["algorithm"] for method in methods] == ["sha256", "md5"]
	assert all(method["type"] == "Hash" for method in methods)
	assert "not collision-resistant tamper protection" in methods[1]["comment"]
assert hashes["zeta"][1]["hashValue"] == "abcdef0123456789" * 2
assert hashes["control-license"][1]["hashValue"] == "0123456789abcdef" * 2
for item in packages:
	assert ("Opkg integrity: algorithm=NOASSERTION; hashValue=NOASSERTION."
		in item["software_attributionText"]) == ("verifiedUsing" not in item)
copyrights = {
	(item["name"], item["software_attributionText"][0]): item["software_copyrightText"]
	for item in packages
}
assert copyrights == {
	("alpha", "Architecture: all"): "NOASSERTION",
	("control-license", "Architecture: arm"): (
		"Copyright 2022 Control Contributors\nCopyright 2023 Additional Contributors"
	),
	("half-configured", "Architecture: arm"): "NOASSERTION",
	("half-installed", "Architecture: arm"): "NOASSERTION",
	("multiarch", "Architecture: all"): "NOASSERTION",
	("multiarch", "Architecture: arm"): "Copyright 2024 ARM Contributors",
	("post-install-failed", "Architecture: arm"): "NOASSERTION",
	("zeta", "Architecture: arm"): (
		'Copyright 2024 "Upstream" \\ Contributors\nCopyright 2025 Another Contributor'
	),
}
assert not any("suppliedBy" in package or "originatedBy" in package for package in packages)
assert not any(element.get("type") == "Organization" for element in graph)
for package in packages:
	architecture = package["software_attributionText"][0][len("Architecture: "):]
	assert package["software_packageUrl"] == (
		"pkg:generic/opkg/" + quote(package["name"], safe="") + "@"
		+ quote(package["software_packageVersion"], safe=":+")
		+ "?arch=" + quote(architecture, safe="")
	)
assert [item["name"] for item in packages] == [
	"alpha", "control-license", "half-configured", "half-installed", "multiarch",
	"multiarch", "post-install-failed", "zeta",
]
assert [item["software_attributionText"][0] for item in packages if item["name"] == "multiarch"] == [
    "Architecture: all", "Architecture: arm",
]
description = packages[-1]["description"]
assert description.splitlines() == ['quote " and slash \\', "continuation text"]
assert packages[-1]["software_attributionText"] == [
	"Architecture: arm", "opkg status: installed", "Opkg License: MIT",
	"Maintainer: Test Maintainer",
	"Opkg repository: no mapped cached-index match; installation origin unknown.",
]
control_package = next(item for item in packages if item["name"] == "control-license")
assert "Opkg License: BSD-3-Clause & Firmware-i915" in control_package["software_attributionText"]
document_element = next(element for element in graph if element.get("type") == "SpdxDocument")
sbom = next(element for element in graph if element.get("type") == "software_Sbom")
assert document_element["rootElement"] == [sbom["spdxId"]]
assert sbom["software_sbomType"] == ["deployed"]
assert sbom["rootElement"] == [package["spdxId"] for package in packages]
creation_info = next(
	element for element in graph
	if element.get("@id") == document_element["creationInfo"]
)
tool = next(element for element in graph if element.get("type") == "Tool")
assert creation_info["createdUsing"] == [tool["spdxId"]]
assert tool["name"] == "opkg-create-sbom 1.0"
data_license = next(
	element for element in graph
	if element.get("spdxId") == document_element["dataLicense"]
)
assert data_license["type"] == "simplelicensing_LicenseExpression"
assert data_license["simplelicensing_licenseExpression"] == "CC0-1.0"
licenses = {
	element["spdxId"]: element["simplelicensing_licenseExpression"]
	for element in graph
	if element.get("type") == "simplelicensing_LicenseExpression"
}
relationships = [
	element for element in graph
	if element.get("type") == "Relationship"
	and element.get("relationshipType") == "hasDeclaredLicense"
]
package_names = {item["spdxId"]: item["name"] for item in packages}
declared = {
	package_names[relationship["from"]]: licenses[relationship["to"][0]]
	for relationship in relationships
}
assert declared == {
	"control-license": "BSD-3-Clause AND LicenseRef-Opkg-2-1",
	"zeta": "MIT",
}
control_expression = next(
	element for element in graph
	if element.get("type") == "simplelicensing_LicenseExpression"
	and element["simplelicensing_licenseExpression"] == declared["control-license"]
)
custom_mapping = control_expression["simplelicensing_customIdToUri"]
assert custom_mapping == [{
	"type": "DictionaryEntry",
	"key": "LicenseRef-Opkg-2-1",
	"value": "urn:spdx:opkg-utils:license-ref:2:1",
}]
assert any(
	element.get("type") == "simplelicensing_SimpleLicensingText"
	and element["spdxId"] == custom_mapping[0]["value"]
	and element["simplelicensing_licenseText"] == "Firmware-i915"
	for element in graph
)
assert not any(item["name"] in {"removed", "config-only"} for item in packages)
dependencies = [
	element for element in graph
	if element.get("type") == "Relationship"
	and element.get("relationshipType") == "dependsOn"
]
dependency_pairs = [
	(package_names[relationship["from"]], package_names[relationship["to"][0]])
	for relationship in dependencies
]
assert len(dependency_pairs) == len(set(dependency_pairs))
assert set(dependency_pairs) == {
	("alpha", "zeta"), ("alpha", "half-configured"),
	("alpha", "half-installed"), ("control-license", "half-configured"),
}
alpha = next(item for item in packages if item["name"] == "alpha")
assert all(name in alpha["comment"] for name in [
	"multiarch", "removed", "config-only", "zeta | half-installed", "shared-api",
])
assert "Opkg Pre-Depends: half-installed, zeta" in alpha["software_attributionText"]
assert any("zeta (>= 1.0)" in relationship["comment"] for relationship in dependencies)
PY

for supplier in 'Example "Vendor" \ Distribution' ' ' ''; do
	OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
		"$SBOM" --supplier="$supplier" > "$TMP_DIR/supplier-output"
	OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
		"$SBOM" --supplier "$supplier" > "$TMP_DIR/supplier-separated-output"
	python3 - "$TMP_DIR/supplier-output" "$TMP_DIR/supplier-separated-output" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
	first = json.load(source)["@graph"]
with open(sys.argv[2], encoding="utf-8") as source:
	second = json.load(source)["@graph"]
for graph in (first, second):
	for element in graph:
		if element.get("type") == "CreationInfo":
			del element["created"]
assert first == second
PY
	python3 - "$TMP_DIR/supplier-output" "$supplier" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
	graph = json.load(source)["@graph"]
packages = [element for element in graph if element.get("type") == "software_Package"]
organizations = [element for element in graph if element.get("type") == "Organization"]
assert len(packages) == 8
assert not any("originatedBy" in package for package in packages)
if sys.argv[2].strip():
	assert len(organizations) == 1
	supplier = organizations[0]
	assert supplier["name"] == sys.argv[2]
	assert supplier["creationInfo"] == packages[0]["creationInfo"]
	assert all(package["suppliedBy"] == supplier["spdxId"] for package in packages)
else:
	assert not organizations
	assert not any("suppliedBy" in package for package in packages)
PY
done

mkdir "$TMP_DIR/config" "$TMP_DIR/lists"
cat > "$TMP_DIR/config/feeds.conf" <<'EOF'
src/gz primary https://example.test/feeds/main/
src mirror https://example.test/feeds/main
src/gz secondary https://example.test/feeds/extra
src/gz no-index https://example.test/feeds/unavailable
EOF
cp "$TMP_DIR/status" "$TMP_DIR/lists/primary"
cp "$TMP_DIR/status" "$TMP_DIR/lists/mirror"
cat > "$TMP_DIR/lists/secondary" <<'EOF'
Package: alpha
Version: 2.0
Architecture: all

Package: zeta
Version: 1.0
Architecture: all
EOF
OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/feed-output"
printf 'alpha\t2.0\tall\thttps://origin.test/release\n' > "$TMP_DIR/origins"
OPKG_ORIGIN_FILE=$TMP_DIR/origins OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/origin-output"
python3 - "$TMP_DIR/feed-output" "$TMP_DIR/origin-output" <<'PY'
import json
import sys
from urllib.parse import parse_qs, urlsplit

def packages(path):
	with open(path, encoding="utf-8") as source:
		return [item for item in json.load(source)["@graph"] if item.get("type") == "software_Package"]

feed_packages = packages(sys.argv[1])
for item in feed_packages:
	qualifiers = parse_qs(urlsplit(item["software_packageUrl"]).query)
	if item["name"] == "alpha":
		assert "repository_url" not in qualifiers
		assert any("ambiguous cached-index" in text for text in item["software_attributionText"])
	else:
		assert qualifiers["repository_url"] == ["https://example.test/feeds/main"]
		assert any("availability only" in text for text in item["software_attributionText"])
origin_packages = packages(sys.argv[2])
alpha = next(item for item in origin_packages if item["name"] == "alpha")
assert parse_qs(urlsplit(alpha["software_packageUrl"]).query)["repository_url"] == ["https://origin.test/release"]
assert any("origin supplied" in text for text in alpha["software_attributionText"])
PY

hash_lists="$TMP_DIR/hash lists'quoted"
mkdir "$hash_lists"
cat > "$hash_lists/unmapped" <<'EOF'
Package: alpha
Version: 2.0
Architecture: all
SHA256sum: 1111111111111111111111111111111111111111111111111111111111111111
MD5sum: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

Package: half-installed
Version: 3
Architecture: arm
SHA256sum: 2222222222222222222222222222222222222222222222222222222222222222
MD5Sum: cccccccccccccccccccccccccccccccc

Package: half-installed
Version: 3
Architecture: arm
SHA256sum: 3333333333333333333333333333333333333333333333333333333333333333
MD5sum: CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC

Package: half-configured
Version: 4
Architecture: arm
SHA256sum: invalid
MD5Sum: 0123456789abcdef0123456789abcdef

Package: post-install-failed
Version: wrong-version
Architecture: arm
SHA256sum: 4444444444444444444444444444444444444444444444444444444444444444
MD5sum: 44444444444444444444444444444444

Package: multiarch
Version: 1
Architecture: arm
SHA256sum: 5555555555555555555555555555555555555555555555555555555555555555
MD5sum: 5555555555555555555555555555555

Package: multiarch
Version: 1
Architecture: all
MD5sum: 77777777777777777777777777777777
MD5Sum: 88888888888888888888888888888888
SHA1sum: 9999999999999999999999999999999999999999

Package: control-license
Version: 6
Architecture: arm
MD5Sum: 99999999999999999999999999999999

Package: zeta
Version: 1.0
Architecture: arm
SHA256sum: 6666666666666666666666666666666666666666666666666666666666666666
MD5sum: 66666666666666666666666666666666
EOF
cp "$hash_lists/unmapped" "$hash_lists/duplicate"
cat > "$hash_lists/md5-conflict" <<'EOF'
Package: alpha
Version: 2.0
Architecture: all
MD5Sum: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
EOF
OPKG_LISTS_DIR="$hash_lists" OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/hash-output"
python3 - "$TMP_DIR/hash-output" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
	packages = [item for item in json.load(source)["@graph"] if item.get("type") == "software_Package"]
hashes = {(item["name"], item["software_attributionText"][0]): item["verifiedUsing"][0]
	for item in packages if "verifiedUsing" in item}
assert set(hashes) == {("alpha", "Architecture: all"), ("zeta", "Architecture: arm"),
	("control-license", "Architecture: arm"), ("multiarch", "Architecture: arm"),
	("half-configured", "Architecture: arm"), ("half-installed", "Architecture: arm")}
assert hashes["half-configured", "Architecture: arm"]["algorithm"] == "md5"
assert hashes["half-configured", "Architecture: arm"]["hashValue"] == "0123456789abcdef" * 2
assert hashes["alpha", "Architecture: all"]["hashValue"] == "1" * 64
assert hashes["multiarch", "Architecture: arm"]["hashValue"] == "5" * 64
assert hashes["zeta", "Architecture: arm"]["hashValue"] == "abcdef0123456789" * 4
assert "installation origin unknown" in hashes["alpha", "Architecture: all"]["comment"]
assert all("repository_url" not in item["software_packageUrl"] for item in packages)
half_installed = next(item for item in packages if item["name"] == "half-installed")
assert any("conflicting cached SHA-256" in text for text in half_installed["software_attributionText"])
assert hashes["half-installed", "Architecture: arm"]["algorithm"] == "md5"
assert hashes["half-installed", "Architecture: arm"]["hashValue"] == "c" * 32
alpha = next(item for item in packages if item["name"] == "alpha")
assert [method["algorithm"] for method in alpha["verifiedUsing"]] == ["sha256"]
assert any("conflicting cached MD5" in text for text in alpha["software_attributionText"])
for item in packages:
	assert ("Opkg integrity: algorithm=NOASSERTION; hashValue=NOASSERTION."
		in item["software_attributionText"]) == ("verifiedUsing" not in item)
	if item["name"] in {"zeta", "control-license"}:
		methods = {method["algorithm"]: method for method in item["verifiedUsing"]}
		assert set(methods) == {"sha256", "md5"}
		expected = "abcdef0123456789" if item["name"] == "zeta" else "0123456789abcdef"
		assert methods["md5"]["hashValue"] == expected * 2
PY

cat > "$hash_lists/invalid-md5" <<'EOF'
Package: multiarch
Version: 1
Architecture: all
MD5sum: zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz

Package: post-install-failed
Version: 5
Architecture: arm
MD5Sum: 0123456789abcdef0123456789abcdef
 continuation-invalidates-hash
EOF
OPKG_LISTS_DIR="$hash_lists" OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/invalid-md5-output"
python3 - "$TMP_DIR/invalid-md5-output" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
	packages = [item for item in json.load(source)["@graph"] if item.get("type") == "software_Package"]
for item in packages:
	if item["name"] == "post-install-failed" or (
		item["name"] == "multiarch" and item["software_attributionText"][0] == "Architecture: all"
	):
		assert "verifiedUsing" not in item
PY

printf 'alpha\t2.0\tall\thttps://conflict.test/release\n' >> "$TMP_DIR/origins"
if OPKG_ORIGIN_FILE=$TMP_DIR/origins OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/conflict-output" 2>/dev/null; then
	printf 'ERROR: conflicting origin mappings were accepted\n' >&2
	exit 1
fi
test ! -s "$TMP_DIR/conflict-output"

printf 'Package: name+tools\nVersion: 2:1.0+git%%/@?#&\303\251\nArchitecture: core2-64\nStatus: install ok installed\n' > "$TMP_DIR/special-status"
cat >> "$TMP_DIR/config/feeds.conf" <<'EOF'
src/gz unsafe https://user:password@example.test/private
src/gz token https://example.test/private?token=secret
src/gz conflicting https://example.test/one
src/gz conflicting https://example.test/two
EOF
for label in unsafe token conflicting; do
	cp "$TMP_DIR/special-status" "$TMP_DIR/lists/$label"
done
OPKG_STATUS_FILE=$TMP_DIR/special-status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/special-output"
OPKG_STATUS_FILE=$TMP_DIR/special-status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/repeated-output"
OPKG_CONFIG_FILE=$TMP_DIR/config/feeds.conf OPKG_CONFIG_DIR= OPKG_LISTS_DIR= \
	OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/no-index-output"
printf 'lists_dir ext %s\n' "$TMP_DIR/lists" > "$TMP_DIR/lists.conf"
(
	unset OPKG_LISTS_DIR
	OPKG_CONFIG_FILE=$TMP_DIR/lists.conf OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
		"$SBOM" > "$TMP_DIR/configured-lists-output"
)
python3 - "$TMP_DIR/special-output" "$TMP_DIR/repeated-output" "$TMP_DIR/no-index-output" "$TMP_DIR/configured-lists-output" <<'PY'
import json
import sys
from urllib.parse import quote

documents = []
for path in sys.argv[1:]:
	with open(path, encoding="utf-8") as source:
		documents.append(json.load(source))
for document in documents[:2]:
	for item in document["@graph"]:
		item.pop("created", None)
assert documents[0] == documents[1]
package = next(item for item in documents[0]["@graph"] if item.get("type") == "software_Package")
assert package["software_packageUrl"] == (
	"pkg:generic/opkg/name%2Btools@" + quote("2:1.0+git%/@?#&\u00e9", safe=":+") + "?arch=core2-64"
)
assert "password" not in json.dumps(documents[0])
assert "secret" not in json.dumps(documents[0])
assert all(
	"repository_url" not in item["software_packageUrl"]
	for item in documents[2]["@graph"] if item.get("type") == "software_Package"
)
assert any(
	"repository_url" in item["software_packageUrl"]
	for item in documents[3]["@graph"] if item.get("type") == "software_Package"
)
PY

for origin in 'malformed row' 'alpha\t2.0\tall\thttps://user:password@example.test/feed'; do
	printf '%b\n' "$origin" > "$TMP_DIR/invalid-origin"
	if OPKG_ORIGIN_FILE=$TMP_DIR/invalid-origin OPKG_STATUS_FILE=$TMP_DIR/status OPKG_INFO_DIR=$TMP_DIR/info \
		"$SBOM" > "$TMP_DIR/invalid-origin-output" 2>/dev/null; then
		printf 'ERROR: invalid origin mapping was accepted\n' >&2
		exit 1
	fi
	test ! -s "$TMP_DIR/invalid-origin-output"
done

if [ -e "$TMP_DIR/opkg-was-called" ]; then
	printf 'ERROR: opkg was invoked\n' >&2
	exit 1
fi

: > "$TMP_DIR/empty-status"
OPKG_STATUS_FILE=$TMP_DIR/empty-status OPKG_INFO_DIR=$TMP_DIR/info PATH=$SBOM_DIR:$PATH \
	opkg-create-sbom > "$TMP_DIR/empty-output"
python3 -m json.tool "$TMP_DIR/empty-output" >/dev/null

cat > "$TMP_DIR/malformed-status" <<'EOF'
Package: missing-version
Architecture: arm
Status: install ok installed
EOF
if OPKG_STATUS_FILE=$TMP_DIR/malformed-status OPKG_INFO_DIR=$TMP_DIR/info \
	"$SBOM" > "$TMP_DIR/malformed-output" 2>/dev/null; then
	printf 'ERROR: malformed installed package was accepted\n' >&2
	exit 1
fi
if [ -s "$TMP_DIR/malformed-output" ]; then
	printf 'ERROR: malformed input produced partial JSON\n' >&2
	exit 1
fi

test "$("$SBOM" --version)" = 'opkg-create-sbom 1.0'

if "$SBOM" --supplier > "$TMP_DIR/missing-supplier-output" 2>/dev/null; then
	printf 'ERROR: supplier option without a value was accepted\n' >&2
	exit 1
fi
test ! -s "$TMP_DIR/missing-supplier-output"

if "$SBOM" --format=cdx >/dev/null 2>&1; then
	printf 'ERROR: unsupported format was accepted\n' >&2
	exit 1
fi

printf 'OK!\n'
