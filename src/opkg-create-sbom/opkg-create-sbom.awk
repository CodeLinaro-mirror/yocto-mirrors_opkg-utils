# SPDX-License-Identifier: MIT
# Parse opkg status records and emit SPDX 3.0.1 JSON-LD.

function fail(message)
{
	if (!failed)
		print "opkg-create-sbom: " message > "/dev/stderr"
	failed = 1
}

function json_string(value, result, character, position, code)
{
	result = "\""
	for (position = 1; position <= length(value); position++) {
		character = substr(value, position, 1)
		if (character == "\"")
			result = result "\\\""
		else if (character == "\\")
			result = result "\\\\"
		else if (character == "\b")
			result = result "\\b"
		else if (character == "\f")
			result = result "\\f"
		else if (character == "\n")
			result = result "\\n"
		else if (character == "\r")
			result = result "\\r"
		else if (character == "\t")
			result = result "\\t"
		else {
			for (code = 1; code < 32; code++) {
				if (character == sprintf("%c", code)) {
					result = result sprintf("\\u%04x", code)
					break
				}
			}
			if (code == 32)
				result = result character
		}
	}
	return result "\""
}

function tuple_key(name, version, architecture)
{
	return length(name) ":" name length(version) ":" version \
		length(architecture) ":" architecture
}

function load_license_list(   line, fields, count, position)
{
	while ((getline line < license_list_path) > 0) {
		if (line ~ /^# SPDX License List /) {
			sub(/^# SPDX License List /, "", line)
			license_list_version = line
		} else if (line !~ /^#/ && line != "") {
			count = split(line, fields, /[ \t]+/)
			for (position = 2; position <= count; position++) {
				if (fields[1] == "L")
					license_ids[tolower(fields[position])] = fields[position]
				else if (fields[1] == "E")
					exception_ids[tolower(fields[position])] = fields[position]
			}
		}
	}
	close(license_list_path)
	if (license_list_version == "")
		fail("SPDX license list is missing its version")
}

function append_token(expression, token)
{
	return expression (expression == "" ? "" : " ") token
}

function register_custom_license(key, id, token, count, reference, uri)
{
	count = ++custom_ref_count[key]
	reference = "LicenseRef-Opkg-" id "-" count
	uri = "urn:spdx:opkg-utils:license-ref:" id ":" count
	custom_references[key, count] = reference
	custom_uris[key, count] = uri
	custom_texts[key, count] = token
	return reference
}

function make_license_expression(key, id, raw, source, tokens, token_count,
			 token, lower, base, normalized, expect_operand,
			 expect_exception, depth, position, valid)
{
	raw = package_license[key]
	source = raw
	gsub(/[ \t]*&[ \t]*/, " AND ", source)
	gsub(/[ \t]*\|[ \t]*/, " OR ", source)
	gsub(/\(/, " ( ", source)
	gsub(/\)/, " ) ", source)
	token_count = split(source, tokens, /[ \t]+/)
	valid = 1
	expect_operand = 1
	expect_exception = 0
	depth = 0
	for (position = 1; position <= token_count; position++) {
		token = tokens[position]
		if (token == "")
			continue
		lower = tolower(token)
		if (lower == "and" || lower == "or") {
			if (expect_operand || expect_exception) {
				valid = 0
				break
			}
		token = toupper(lower)
			normalized = append_token(normalized, token)
			expect_operand = 1
			continue
		}
		if (lower == "with") {
			if (expect_operand || expect_exception) {
				valid = 0
				break
			}
			normalized = append_token(normalized, "WITH")
			expect_exception = 1
			continue
		}
		if (token == "(") {
			if (!expect_operand || expect_exception) {
				valid = 0
				break
			}
			normalized = append_token(normalized, token)
			depth++
			continue
		}
		if (token == ")") {
			if (expect_operand || expect_exception || depth == 0) {
				valid = 0
				break
			}
			normalized = append_token(normalized, token)
			depth--
			continue
		}
		if (expect_exception) {
			if (!(lower in exception_ids)) {
				valid = 0
				break
			}
			normalized = append_token(normalized, exception_ids[lower])
			expect_exception = 0
			expect_operand = 0
			continue
		}
		if (!expect_operand) {
			valid = 0
			break
		}
		base = token
		if (base ~ /\+$/)
			sub(/\+$/, "", base)
		lower = tolower(base)
		if (lower in license_ids)
			token = license_ids[lower] (token ~ /\+$/ ? "+" : "")
		else
			token = register_custom_license(key, id, token)
		normalized = append_token(normalized, token)
		expect_operand = 0
	}
	if (expect_operand || expect_exception || depth != 0)
		valid = 0
	if (!valid) {
		for (position = 1; position <= custom_ref_count[key]; position++) {
			delete custom_references[key, position]
			delete custom_uris[key, position]
			delete custom_texts[key, position]
		}
		custom_ref_count[key] = 0
		normalized = register_custom_license(key, id, raw)
	}
	license_expressions[key] = normalized
	return normalized
}

function load_control_metadata(name, version, architecture, path, line, field,
			 colon, value, control_fields)
{
	for (field in control_metadata)
		delete control_metadata[field]
	if (info_dir == "" || name !~ /^[A-Za-z0-9+_.-]+$/)
		return
	path = info_dir "/" name ".control"
	while ((getline line < path) > 0) {
		if (line ~ /^[ \t]/) {
			if (field != "")
				control_fields[field] = control_fields[field] "\n" substr(line, 2)
			continue
		}
		colon = index(line, ":")
		if (colon < 2)
			continue
		field = substr(line, 1, colon - 1)
		value = substr(line, colon + 1)
		sub(/^[ \t]+/, "", value)
		control_fields[field] = value
	}
	close(path)
	if (control_fields["Package"] != name ||
	    control_fields["Version"] != version ||
	    control_fields["Architecture"] != architecture)
		return
	for (field in control_fields)
		control_metadata[field] = control_fields[field]
}

function save_record(   status_count, status_words, state, name, version,
			 architecture, key, position, algorithm)
{
	if (!("Package" in fields)) {
		fail("status stanza is missing Package")
		return
	}
	if (!("Status" in fields)) {
		fail("status stanza for " fields["Package"] " is missing Status")
		return
	}
	status_count = split(fields["Status"], status_words, /[ \t]+/)
	if (status_count != 3) {
		fail("invalid Status for " fields["Package"] ": " fields["Status"])
		return
	}
	state = status_words[3]
	if (state == "not-installed" || state == "config-files")
		return
	if (state != "installed" && state != "unpacked" &&
	    state != "half-installed" && state != "half-configured" &&
	    state != "post-inst-failed") {
		fail("unknown opkg state for " fields["Package"] ": " state)
		return
	}
	if (!("Version" in fields) || !("Architecture" in fields)) {
		fail("installed package " fields["Package"] \
			" is missing Version or Architecture")
		return
	}
	name = fields["Package"]
	version = fields["Version"]
	architecture = fields["Architecture"]
	if (name == "" || version == "" || architecture == "") {
		fail("installed package has an empty Package, Version, or Architecture")
		return
	}
	key = tuple_key(name, version, architecture)
	if (key in records) {
		fail("duplicate installed package identity: " name " " version \
			" " architecture)
		return
	}
	records[key] = 1
	count++
	keys[count] = key
	package_name[key] = name
	package_version[key] = version
	package_architecture[key] = architecture
	package_status[key] = state
	package_description[key] = fields["Description"]
	load_control_metadata(name, version, architecture)
	package_license[key] = fields["License"]
	if (package_license[key] == "")
		package_license[key] = control_metadata["License"]
	package_copyright[key] = fields["Copyright"]
	if (package_copyright[key] ~ /^[[:space:]]*$/)
		package_copyright[key] = control_metadata["Copyright"]
	if (package_copyright[key] ~ /^[[:space:]]*$/)
		package_copyright[key] = "NOASSERTION"
	for (position = 1; position <= 2; position++) {
		algorithm = hash_algorithms[position]
		package_hash[key, algorithm] = metadata_hash(fields, algorithm)
		package_hash_source[key, algorithm] = "opkg status"
		if (package_hash[key, algorithm] == "") {
			package_hash[key, algorithm] = metadata_hash(control_metadata, algorithm)
			package_hash_source[key, algorithm] = "identity-matched installed opkg control"
		}
	}
	package_depends[key] = ("Depends" in fields) ? fields["Depends"] : control_metadata["Depends"]
	package_pre_depends[key] = ("Pre-Depends" in fields) ? fields["Pre-Depends"] : control_metadata["Pre-Depends"]
	package_provides[key] = ("Provides" in fields) ? fields["Provides"] : control_metadata["Provides"]
	package_maintainer[key] = fields["Maintainer"]
	package_homepage[key] = fields["Homepage"]
	package_source[key] = fields["Source"]
}

function flush_stanza(   field)
{
	if (stanza_started)
		save_record()
	for (field in fields)
		delete fields[field]
	current_field = ""
	stanza_started = 0
}

function less(left, right)
{
	if (package_name[left] != package_name[right])
		return package_name[left] < package_name[right]
	if (package_version[left] != package_version[right])
		return package_version[left] < package_version[right]
	return package_architecture[left] < package_architecture[right]
}

function dependency_name(value)
{
	gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", value)
	sub(/[ \t]*\([^()]*\)$/, "", value)
	if (value !~ /^[A-Za-z0-9+_.-]+$/)
		return ""
	return value
}

function add_provider(name, id)
{
	if (name == "" || (name, id) in provider_seen)
		return
	provider_seen[name, id] = 1
	provider_ids[name, ++provider_count[name]] = id
}

function resolve_dependencies(key, id, raw, field_name, clauses, clause_count,
			 clause_index, alternatives, alternative_count, alternative_index,
			 name, provider_index, target, candidates, candidate_count)
{
	clause_count = split(raw, clauses, /,/)
	for (clause_index = 1; clause_index <= clause_count; clause_index++) {
		for (target in candidates)
			delete candidates[target]
		candidate_count = 0
		alternative_count = split(clauses[clause_index], alternatives, /\|/)
		for (alternative_index = 1; alternative_index <= alternative_count; alternative_index++) {
			name = dependency_name(alternatives[alternative_index])
			for (provider_index = 1; provider_index <= provider_count[name]; provider_index++) {
				target = provider_ids[name, provider_index]
				if (!(target in candidates)) {
					candidates[target] = 1
					candidate_count++
				}
			}
		}
		if (candidate_count != 1) {
			if (clauses[clause_index] != "")
				dependency_notes[key] = dependency_notes[key] field_name ": " \
					clauses[clause_index] "; "
			continue
		}
		for (target in candidates) {
			if (target != id && !((id, target) in depends_on))
				depends_on[id, target] = field_name ": " clauses[clause_index]
		}
	}
}

function prepare_dependencies(   position, key, provided, provided_count, provided_index)
{
	for (position = 1; position <= count; position++) {
		key = keys[position]
		add_provider(package_name[key], position)
		provided_count = split(package_provides[key], provided, /,/)
		for (provided_index = 1; provided_index <= provided_count; provided_index++)
			add_provider(dependency_name(provided[provided_index]), position)
	}
	for (position = 1; position <= count; position++) {
		key = keys[position]
		resolve_dependencies(key, position, package_depends[key], "Depends")
		resolve_dependencies(key, position, package_pre_depends[key], "Pre-Depends")
	}
}

function purl_encode(value, version_component, position, character, encoded)
{
	for (position = 1; position <= length(value); position++) {
		character = substr(value, position, 1)
		if (character ~ /^[A-Za-z0-9._~-]$/ || (version_component && character ~ /^[:+]$/))
			encoded = encoded character
		else
			encoded = encoded sprintf("%%%02X", byte_value[character])
	}
	return encoded
}

function repository_url_valid(url, authority, escaped)
{
	if (url !~ /^(https?|ftp):\/\/[^\/?#]+(\/[^?#]*)?$/ || url ~ /[[:space:][:cntrl:]]/)
		return 0
	authority = url
	sub(/^[a-z]+:\/\//, "", authority)
	sub(/\/.*/, "", authority)
	escaped = url
	gsub(/%[0-9A-Fa-f][0-9A-Fa-f]/, "", escaped)
	return authority !~ /@/ && escaped !~ /%/
}

function load_feed_config(path, line, words, word_count, label, url)
{
	while ((getline line < path) > 0) {
		sub(/\r$/, "", line)
		sub(/^[ \t]+/, "", line)
		word_count = split(line, words, /[ \t]+/)
		if (word_count < 3 || line ~ /^#/)
			continue
		if (words[1] == "lists_dir" || (words[1] == "option" && words[2] == "lists_dir")) {
			configured_lists_dir = words[3]
			continue
		}
		if (words[1] != "src" && words[1] != "src/gz")
			continue
		label = words[2]
		url = words[3]
		if (label !~ /^[A-Za-z0-9+_.-]+$/ || label == "." || label == ".." || !repository_url_valid(url))
			continue
		sub(/\/+$/, "", url)
		if (label in feed_urls && feed_urls[label] != url)
			feed_conflicts[label] = 1
		feed_urls[label] = url
	}
	close(path)
}

function save_feed_record(metadata, url, key, hash, position, algorithm)
{
	if (metadata["invalid"] || metadata["Package"] == "" ||
	    metadata["Version"] == "" || metadata["Architecture"] == "")
		return
	key = tuple_key(metadata["Package"], metadata["Version"], metadata["Architecture"])
	if (!(key in records))
		return
	for (position = 1; position <= 2; position++) {
		algorithm = hash_algorithms[position]
		hash = metadata["hash_invalid", algorithm] ? "" : metadata_hash(metadata, algorithm)
		if (hash != "") {
			if ((key, algorithm) in cached_hash && cached_hash[key, algorithm] != hash)
				cached_hash_conflict[key, algorithm] = 1
			cached_hash[key, algorithm] = hash
		}
	}
	if (url == "" || (key, url) in repository_seen)
		return
	repository_seen[key, url] = 1
	repository_count[key]++
	repository_match[key] = url
}

function load_feed_index(path, url, line, metadata, colon, field, value)
{
	while ((getline line < path) > 0) {
		sub(/\r$/, "", line)
		if (line ~ /^[ \t]*$/) {
			save_feed_record(metadata, url)
			for (field in metadata)
				delete metadata[field]
			field = ""
			continue
		}
		if (line ~ /^[ \t]/) {
			if (field == "SHA256sum")
				metadata["hash_invalid", "sha256"] = 1
			else if (field == "MD5sum")
				metadata["hash_invalid", "md5"] = 1
			continue
		}
		colon = index(line, ":")
		field = substr(line, 1, colon - 1)
		if (field == "MD5Sum")
			field = "MD5sum"
		if (field != "Package" && field != "Version" && field != "Architecture" &&
		    field != "SHA256sum" && field != "MD5sum")
			continue
		if (field in metadata) {
			if (field == "SHA256sum")
				metadata["hash_invalid", "sha256"] = 1
			else if (field == "MD5sum")
				metadata["hash_invalid", "md5"] = 1
			else
				metadata["invalid"] = 1
		}
		value = substr(line, colon + 1)
		sub(/^[ \t]+/, "", value)
		metadata[field] = value
	}
	close(path)
	save_feed_record(metadata, url)
}

function load_origins(path, line, columns, column_count, line_number, key)
{
	if (path == "")
		return
	while ((getline line < path) > 0) {
		line_number++
		sub(/\r$/, "", line)
		if (line == "" || line ~ /^#/)
			continue
		column_count = split(line, columns, /\t/)
		if (column_count != 4 || columns[1] == "" || columns[2] == "" ||
		    columns[3] == "" || !repository_url_valid(columns[4])) {
			fail("invalid origin mapping at line " line_number)
			break
		}
		sub(/\/+$/, "", columns[4])
		key = tuple_key(columns[1], columns[2], columns[3])
		if (key in origin_urls && origin_urls[key] != columns[4]) {
			fail("conflicting origin mappings at line " line_number)
			break
		}
		origin_urls[key] = columns[4]
	}
	close(path)
}

function shell_quote(value, result, position, character)
{
	result = "'"
	for (position = 1; position <= length(value); position++) {
		character = substr(value, position, 1)
		result = result (character == "'" ? "'\\''" : character)
	}
	return result "'"
}

function load_cached_hashes(lists_dir, command, path)
{
	if (lists_dir == "" || lists_dir ~ /[[:cntrl:]]/)
		return
	command = "for file in " shell_quote(lists_dir) "/*; do " \
		"case \"$file\" in *'\n'*) continue;; esac; " \
		"if [ -f \"$file\" ] && [ -r \"$file\" ]; then printf '%s\\n' \"$file\"; fi; done"
	while ((command | getline path) > 0)
		if (path !~ /[[:cntrl:]]/)
			load_feed_index(path, "")
	close(command)
}

function prepare_repositories(paths, path_count, position, lists_dir, label, key, algorithm)
{
	path_count = split(ENVIRON["OPKG_SBOM_CONFIG_FILES"], paths, /\n/)
	for (position = 1; position <= path_count; position++)
		if (paths[position] != "")
			load_feed_config(paths[position])
	lists_dir = configured_lists_dir != "" ? configured_lists_dir : ENVIRON["OPKG_SBOM_DEFAULT_LISTS_DIR"]
	if ("OPKG_LISTS_DIR" in ENVIRON)
		lists_dir = ENVIRON["OPKG_LISTS_DIR"]
	if (lists_dir != "")
		for (label in feed_urls)
			if (!(label in feed_conflicts))
				load_feed_index(lists_dir "/" label, feed_urls[label])
	load_cached_hashes(lists_dir)
	load_origins(ENVIRON["OPKG_ORIGIN_FILE"])
	for (key in records) {
		for (position = 1; position <= 2; position++) {
			algorithm = hash_algorithms[position]
			if (package_hash[key, algorithm] == "" && !((key, algorithm) in cached_hash_conflict)) {
				package_hash[key, algorithm] = cached_hash[key, algorithm]
				package_hash_source[key, algorithm] = "exact-identity cached opkg indexes; installation origin unknown"
			}
		}
		if (key in origin_urls) {
			package_repository[key] = origin_urls[key]
			repository_notes[key] = "Opkg repository: installation origin supplied by OPKG_ORIGIN_FILE."
		} else if (repository_count[key] == 1) {
			package_repository[key] = repository_match[key]
			repository_notes[key] = "Opkg repository: exact identity found in a mapped cached index; availability only, installation origin unknown."
		} else if (repository_count[key] > 1) {
			repository_notes[key] = "Opkg repository: ambiguous cached-index matches; installation origin unknown."
		} else {
			repository_notes[key] = "Opkg repository: no mapped cached-index match; installation origin unknown."
		}
	}
}

function package_purl(key, value)
{
	value = "pkg:generic/opkg/" purl_encode(package_name[key]) "@" \
		purl_encode(package_version[key], 1) "?arch=" purl_encode(package_architecture[key])
	if (package_repository[key] != "")
		value = value "&repository_url=" purl_encode(package_repository[key])
	return value
}

function validated_hash(value, algorithm, digest_length)
{
	digest_length = algorithm == "sha256" ? 64 : 32
	gsub(/^[ \t]+|[ \t]+$/, "", value)
	if (length(value) != digest_length || value ~ /[^0-9A-Fa-f]/)
		return ""
	return tolower(value)
}

function metadata_hash(metadata, algorithm, value, legacy_value)
{
	if (algorithm == "sha256")
		return validated_hash(metadata["SHA256sum"], algorithm)
	value = validated_hash(metadata["MD5sum"], algorithm)
	legacy_value = validated_hash(metadata["MD5Sum"], algorithm)
	if (value != "" && legacy_value != "" && value != legacy_value)
		return ""
	return value != "" ? value : legacy_value
}

function package_has_hash(key)
{
	return package_hash[key, "sha256"] != "" || package_hash[key, "md5"] != ""
}

function emit_hashes(key, position, algorithm, emitted, comment)
{
	for (position = 1; position <= 2; position++) {
		algorithm = hash_algorithms[position]
		if (package_hash[key, algorithm] == "")
			continue
		print (emitted++ ? "," : ",\"verifiedUsing\":[") \
			"{\"type\":\"Hash\",\"algorithm\":" json_string(algorithm) \
			",\"hashValue\":" json_string(package_hash[key, algorithm])
		comment = "Package archive " (algorithm == "sha256" ? "SHA-256" : "MD5") \
			" from " package_hash_source[key, algorithm] "; not a verification of installed files."
		if (algorithm == "md5")
			comment = comment " MD5 is retained for compatibility, not collision-resistant tamper protection."
		print ",\"comment\":" json_string(comment) "}"
	}
	if (emitted)
		print "]"
}

function emit_package(key, id, attribution, position, algorithm)
{
	print "{\"spdxId\":" json_string("urn:spdx:opkg-utils:package:" id) \
		",\"type\":\"software_Package\"" \
		",\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\"" \
		",\"name\":" json_string(package_name[key]) \
		",\"software_packageVersion\":" json_string(package_version[key]) \
		",\"software_packageUrl\":" json_string(package_purl(key)) \
		",\"software_copyrightText\":" json_string(package_copyright[key])
	emit_hashes(key)
	if (supplier_name != "")
		print ",\"suppliedBy\":\"urn:spdx:opkg-utils:supplier\""
	if (package_description[key] != "")
		print ",\"description\":" json_string(package_description[key])
	if (package_homepage[key] != "")
		print ",\"software_homePage\":" json_string(package_homepage[key])
	if (package_source[key] != "")
		print ",\"software_sourceInfo\":" json_string(package_source[key])
	if (dependency_notes[key] != "")
		print ",\"comment\":" json_string("Dependency declarations without a unique installed target: " dependency_notes[key])
	attribution = json_string("Architecture: " package_architecture[key]) \
		"," json_string("opkg status: " package_status[key])
	if (package_license[key] != "")
		attribution = attribution "," \
			json_string("Opkg License: " package_license[key])
	if (package_maintainer[key] != "")
		attribution = attribution "," \
			json_string("Maintainer: " package_maintainer[key])
	if (package_depends[key] != "")
		attribution = attribution "," json_string("Opkg Depends: " package_depends[key])
	if (package_pre_depends[key] != "")
		attribution = attribution "," json_string("Opkg Pre-Depends: " package_pre_depends[key])
	if (package_provides[key] != "")
		attribution = attribution "," json_string("Opkg Provides: " package_provides[key])
	if (!package_has_hash(key))
		attribution = attribution "," json_string("Opkg integrity: algorithm=NOASSERTION; hashValue=NOASSERTION.")
	for (position = 1; position <= 2; position++) {
		algorithm = hash_algorithms[position]
		if (package_hash[key, algorithm] == "" && (key, algorithm) in cached_hash_conflict)
			attribution = attribution "," json_string("Opkg integrity: conflicting cached " \
				(algorithm == "sha256" ? "SHA-256" : "MD5") \
				" values for this identity; no archive hash asserted for this algorithm.")
	}
	attribution = attribution "," json_string(repository_notes[key])
	print ",\"software_attributionText\":[" attribution "]}"
}

function emit_declared_license(key, id, license_id, expression, position,
			 custom_count)
{
	license_id = "urn:spdx:opkg-utils:license-expression:" id
	expression = make_license_expression(key, id)
	custom_count = custom_ref_count[key]
	printf "{\"spdxId\":%s,\"type\":\"simplelicensing_LicenseExpression\"", \
		json_string(license_id)
	printf ",\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\""
	printf ",\"simplelicensing_licenseExpression\":%s", json_string(expression)
	printf ",\"simplelicensing_licenseListVersion\":%s", \
		json_string(license_list_version)
	if (custom_count > 0) {
		printf ",\"simplelicensing_customIdToUri\":["
		for (position = 1; position <= custom_count; position++) {
			if (position > 1)
				printf ","
			printf "{\"type\":\"DictionaryEntry\",\"key\":%s,\"value\":%s}", \
				json_string(custom_references[key, position]), \
				json_string(custom_uris[key, position])
		}
		printf "]"
	}
	print "}"
	for (position = 1; position <= custom_count; position++) {
		printf ",\n"
		print "{\"spdxId\":" json_string(custom_uris[key, position]) \
			",\"type\":\"simplelicensing_SimpleLicensingText\"" \
			",\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\"" \
			",\"simplelicensing_licenseText\":" \
			json_string(custom_texts[key, position]) "}"
	}
	printf ",\n"
	print "{\"spdxId\":" \
		json_string("urn:spdx:opkg-utils:declared-license:" id) \
		",\"type\":\"Relationship\"" \
		",\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\"" \
		",\"from\":" json_string("urn:spdx:opkg-utils:package:" id) \
		",\"relationshipType\":\"hasDeclaredLicense\"" \
		",\"to\":[" json_string(license_id) "]}"
}

BEGIN {
	hash_algorithms[1] = "sha256"
	hash_algorithms[2] = "md5"
	supplier_name = ENVIRON["OPKG_SBOM_SUPPLIER"]
	if (supplier_name ~ /^[[:space:]]*$/)
		supplier_name = ""
	for (byte_index = 1; byte_index < 256; byte_index++)
		byte_value[sprintf("%c", byte_index)] = byte_index
	load_license_list()
}

{
	line = $0
	if (line ~ /^[ \t]*$/) {
		flush_stanza()
		next
	}
	stanza_started = 1
	if (line ~ /^[ \t]/) {
		if (current_field == "") {
			fail("continuation line without a preceding field at line " FNR)
		} else {
			fields[current_field] = fields[current_field] "\n" substr(line, 2)
		}
		next
	}
	colon = index(line, ":")
	if (colon < 2) {
		fail("invalid control line " FNR)
		next
	}
	current_field = substr(line, 1, colon - 1)
	if (current_field !~ /^[A-Za-z0-9][A-Za-z0-9-]*$/) {
		fail("invalid field name at line " FNR)
		next
	}
	if (current_field in fields) {
		fail("duplicate field " current_field " at line " FNR)
		next
	}
	value = substr(line, colon + 1)
	sub(/^[ \t]+/, "", value)
	fields[current_field] = value
}

END {
	flush_stanza()
	if (!failed)
		prepare_repositories()
	if (failed)
		exit 1

	print "{\"@context\":\"https://spdx.org/rdf/3.0.1/spdx-context.jsonld\","
	print "\"@graph\":["

	for (i = 2; i <= count; i++) {
		key = keys[i]
		j = i - 1
		while (j >= 1 && less(key, keys[j])) {
			keys[j + 1] = keys[j]
			j--
		}
		keys[j + 1] = key
	}
	prepare_dependencies()

	print "{\"@id\":\"urn:spdx:opkg-utils:creation-info\","
	print "\"type\":\"CreationInfo\",\"created\":" json_string(created) ","
	print "\"createdBy\":[\"SpdxOrganization\"],\"specVersion\":\"3.0.1\","
	print "\"createdUsing\":[\"urn:spdx:opkg-utils:generator\"]},"
	print "{\"spdxId\":\"urn:spdx:opkg-utils:generator\",\"type\":\"Tool\","
	print "\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\","
	print "\"name\":" json_string("opkg-create-sbom " tool_version) "},"

	if (supplier_name != "" && count > 0) {
		print "{\"spdxId\":\"urn:spdx:opkg-utils:supplier\",\"type\":\"Organization\","
		print "\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\","
		print "\"name\":" json_string(supplier_name) \
			",\"comment\":\"Package supplier asserted by the caller through --supplier.\"},"
	}

	for (i = 1; i <= count; i++) {
		key = keys[i]
		if (i > 1)
			printf ",\n"
		emit_package(key, i)
	}
	for (i = 1; i <= count; i++) {
		key = keys[i]
		if (package_license[key] != "") {
			printf ",\n"
			emit_declared_license(key, i)
		}
	}
	for (i = 1; i <= count; i++) {
		for (j = 1; j <= count; j++) {
			if (!((i, j) in depends_on))
				continue
			printf ",\n"
			print "{\"spdxId\":" json_string("urn:spdx:opkg-utils:dependency:" i ":" j) \
				",\"type\":\"Relationship\",\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\"" \
				",\"relationshipType\":\"dependsOn\",\"from\":" json_string("urn:spdx:opkg-utils:package:" i) \
				",\"to\":[" json_string("urn:spdx:opkg-utils:package:" j) "]" \
				",\"comment\":" json_string("Declared opkg " depends_on[i, j] "; version constraints not evaluated.") "}"
		}
	}
	if (count > 0)
		printf ",\n"
	print "{\"spdxId\":\"urn:spdx:opkg-utils:data-license\","
	print "\"type\":\"simplelicensing_LicenseExpression\",\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\","
	print "\"simplelicensing_licenseExpression\":\"CC0-1.0\"},"
	print "{\"spdxId\":\"urn:spdx:opkg-utils:sbom\","
	print "\"type\":\"software_Sbom\",\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\","
	print "\"name\":\"opkg installed package inventory\","
	print "\"software_sbomType\":[\"deployed\"],"
	print "\"profileConformance\":[\"core\",\"software\"],\"rootElement\":["
	for (i = 1; i <= count; i++) {
		if (i > 1)
			printf ","
		printf "%s", json_string("urn:spdx:opkg-utils:package:" i)
	}
	print "]},"
	print "{\"spdxId\":\"urn:spdx:opkg-utils:document\","
	print "\"type\":\"SpdxDocument\",\"creationInfo\":\"urn:spdx:opkg-utils:creation-info\","
	print "\"name\":\"opkg installed package inventory\","
	print "\"dataLicense\":\"urn:spdx:opkg-utils:data-license\","
	print "\"profileConformance\":[\"core\",\"software\"],"
	print "\"rootElement\":[\"urn:spdx:opkg-utils:sbom\"]}]}"
}
