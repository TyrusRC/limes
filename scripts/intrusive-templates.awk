# Prints every nuclei template (one path per line) that changes or runs something on its target, logs in with default
# credentials, or floods or fuzzes it. None of these runs at any scan level.
#
# Usage: LC_ALL=C awk -v ids=denied-templates.txt -f intrusive-templates.awk TEMPLATE.yaml...
#
# `ids` names templates by id, one per line; the other rules catch the same kinds in templates added later, by their tags
# and by what their requests and matchers say. They err towards dropping. The excluded tags are also passed to nuclei.

BEGIN {
  while ((status = (getline line < ids)) > 0) {
    sub(/#.*/, "", line)
    gsub(/[ \t\r]/, "", line)
    if (line != "") denied[tolower(line)] = 1
  }
  if (status < 0 || ids == "") { print "intrusive-templates.awk: cannot read the id list" > "/dev/stderr"; exit 2 }
  split("dos,fuzz,intrusive,instrusive,bruteforce,brute-force,default-login,rce,cmdi,code-injection,ssti,deserialization,fileupload,file-upload,smuggling,desync,prototype-pollution,creds-stuffing", list, ",")
  for (i in list) excluded[list[i]] = 1
}

function deny() { if (!done) print FILENAME; done = 1 }

FNR == 1 { done = 0 }
done { next }
{ sub(/\r$/, "") }
/^id:/ {
  value = substr($0, 4)
  gsub(/[ \t"\047]/, "", value)
  if (tolower(value) in denied) deny()
}
/^  tags:/ {
  value = tolower(substr($0, 8))
  gsub(/[ \t"\047\[\]]/, "", value)
  # Tags written as a list on their own lines cannot be judged.
  if (value == "") deny()
  count = split(value, tags, ",")
  for (i = 1; i <= count; i++) if (tags[i] in excluded) deny()
}
# The content rules below ignore case.
{ lower = tolower($0) }
# A request that writes: an HTTP method that changes things or is only filled in at run time, or a file upload.
lower ~ /^[ \t]*(- )?method:[ \t]*["\047]?(put|delete|patch|[{][{])/ { deny() }
# The same as the request line of a raw request, as a block line or a quoted list item.
lower ~ /^[ \t]+(- )?["\047]?(put|delete|patch) +(\/|[{][{])/ || lower ~ /filename=\\?"/ { deny() }
# The proof is the output of a command, or the delay of one.
# `gid=` in any case only as a word of its own, or `orgId=` in a URL would count.
lower ~ /uid=(\[|\\+d|\(|0)|(^|[^a-z])gid=|duration(_[0-9]+)? *>=?/ || /gid=/ { deny() }
