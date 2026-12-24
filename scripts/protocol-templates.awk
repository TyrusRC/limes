# Prints every dns or ssl nuclei template (one path per line) that is NOT proven to ask only about the target it is given.
#
# Usage: LC_ALL=C awk -v protocol=dns|ssl -f protocol-templates.awk TEMPLATE.yaml...
#
# A dns template may only query the target name or names below it, through the resolvers nuclei is given; an ssl template
# may only connect to the host and port it is given. Like unsafe-templates.awk this is not a YAML parser: it accepts the
# plain subset of YAML the templates are written in, with a closed list of keys, and rejects a file as soon as a line is
# outside it. So a resolver list, a trace, a fixed port, a flow script or another protocol can never ship.

BEGIN {
  if (protocol != "dns" && protocol != "ssl") { print "protocol-templates.awk: set protocol=dns or ssl" > "/dev/stderr"; exit 2 }
  target_key = protocol == "dns" ? "name" : "address"
  list(request_keys, protocol == "dns" ? "name,type,class,recursion,retries,payloads,matchers,matchers-condition,extractors" \
    : "address,min_version,max_version,matchers,matchers-condition,extractors")
  list(nested_keys, "type,words,regex,dsl,part,condition,negative,name,group,internal,case-insensitive,json,kval,encoding,status,binary")
  # Names nuclei fills in from the target.
  list(reserved, "fqdn,rdn,dn,tld,sd,host,port,hostname,input")
}

function list(into, text,    parts, i, count) { count = split(text, parts, ","); for (i = 1; i <= count; i++) into[parts[i]] = 1 }

function reject() { if (!rejected) print FILENAME; rejected = 1 }

# The value without its quotes and a trailing comment; rejects what is not one complete plain or quoted scalar.
function scalar(text,    quote, rest) {
  quote = substr(text, 1, 1)
  if (quote == "\"") {
    if (!match(text, /^"([^"\\]|\\[^xuU])*"/)) { reject(); return "" }
  } else if (quote == "\047") {
    if (!match(text, /^\047([^\047]|\047\047)*\047/)) { reject(); return "" }
  } else {
    if (text ~ /^[{}&*!%@`,|>\]\[]/ || text ~ /^[?] /) { reject(); return "" }
    sub(/ +#.*$/, "", text)
    sub(/ +$/, "", text)
    if (text ~ /: / || text ~ /:$/) reject()
    return text
  }
  rest = substr(text, RLENGTH + 1)
  if (rest !~ /^ *( #.*)?$/) { reject(); return "" }
  return substr(text, 2, RLENGTH - 2)
}

function value_of(text) {
  if (text ~ /^\[/) {
    if (text ~ /[{}]|\\[xuU]/ || text !~ /\] *( #.*)?$/) reject()
    return ""
  }
  return scalar(text)
}

function check_target(value) {
  if (protocol == "ssl") {
    if (value != "{{Host}}:{{Port}}") reject()
  } else if (value !~ /^(([A-Za-z0-9_-]|[{][{](randstr|selector|service)[}][}])+[.])*[{][{]FQDN[}][}]$/) reject()
}

FNR == 1 { rejected = in_info = in_protocol = 0 }
rejected { next }
{
  sub(/\r$/, "")
  if (/\r|\302\205|\342\200[\250\251]|\357\273\277|\t/) { reject(); next }
}
/^ *(#.*)?$/ { next }
/^[^ ]/ {
  in_info = in_protocol = 0
  if ($0 ~ /^info: *$/) in_info = 1
  else if ($0 == protocol ":") { in_protocol = 1; item_column = -1; section = "" }
  else if ($0 !~ /^id: [A-Za-z0-9_.-]+ *$/) reject()
  next
}
in_info { next }
!in_protocol { reject(); next }
{
  # A dsl helper that looks a name up would ask about whatever it is given.
  if (tolower($0) ~ /(resolve|getnetworkport|wait_for|llm_prompt) *\(/) { reject(); next }
  match($0, /^ */)
  column = RLENGTH
  text = substr($0, column + 1)
  dashes = 0
  dash_column = column
  while (match(text, /^- +/)) {
    column += RLENGTH
    text = substr(text, RLENGTH + 1)
    dashes++
  }
  if (dashes > 1) { reject(); next }
  starts_item = 0
  if (item_column < 0) {
    if (dashes != 1) { reject(); next }
    item_column = dash_column
    request_column = column
    starts_item = 1
  } else if (dashes == 1 && dash_column == item_column) {
    if (column != request_column) { reject(); next }
    starts_item = 1
  }
  if (column < request_column) { reject(); next }
  if (match(text, /^[A-Za-z0-9_-]+ *:( +|$)/)) {
    key = text
    sub(/ *:.*$/, "", key)
    text = substr(text, RLENGTH + 1)
    # The first key of every request names its target, so none is left to a default.
    if (starts_item && key != target_key) { reject(); next }
    if (column == request_column) {
      if (!(key in request_keys)) { reject(); next }
      section = key
      if (key == target_key) { check_target(value_of(text)); next }
    } else if (section == "payloads") {
      if (tolower(key) in reserved) { reject(); next }
    } else if ((section != "matchers" && section != "extractors") || !(key in nested_keys)) { reject(); next }
    if (text != "" && text !~ /^#/) value_of(text)
    next
  }
  # Anything else is one item of a list of values.
  if (dashes != 1 || starts_item || section == "") { reject(); next }
  value_of(text)
}
