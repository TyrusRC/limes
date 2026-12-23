# Prints every nuclei template (one path per line) that is NOT proven to talk only to the service it is given.
#
# Usage: LC_ALL=C awk -f unsafe-templates.awk TEMPLATE.yaml...
#
# A template that asks another host would send the scan identity there. This is not a YAML parser: it accepts the plain
# subset of YAML the templates are written in and rejects a file as soon as a line is outside it, so a construct it does
# not know (flow mappings, anchors, quoted keys, multi-line strings, ...) can never hide a request. It works with mawk
# and gawk. The rules:
#   - only the top-level keys below, so no protocol but http and no self-contained template;
#   - every item of a `path:` list is the base variable followed by `/`, `?` or nothing;
#   - `@Host:` only names {{Hostname}}, and the lines before a raw request line are plain annotations;
#   - nothing redefines a base variable, and flow scripts load no network module.

function reject() { if (!rejected) print FILENAME; rejected = 1 }

function indent_of(text) { match(text, /^ */); return RLENGTH }

# The value without its quotes and a trailing comment; rejects what is not one complete plain or quoted scalar.
function scalar(text,    quote, rest) {
  quote = substr(text, 1, 1)
  if (quote == "\"") {
    # A numeric escape could spell anything, a host annotation included.
    if (!match(text, /^"([^"\\]|\\[^xuU])*"/)) { reject(); return "" }
  } else if (quote == "\047") {
    if (!match(text, /^\047([^\047]|\047\047)*\047/)) { reject(); return "" }
  } else {
    if (text ~ /^[{}&*!%@`,|>\]]/ || text ~ /^[?] /) { reject(); return "" }
    sub(/ +#.*$/, "", text)
    sub(/ +$/, "", text)
    # A plain scalar cannot hold `: `; if one does, the line is something else.
    if (text ~ /: / || text ~ /:$/) reject()
    return text
  }
  rest = substr(text, RLENGTH + 1)
  if (rest !~ /^ *( #.*)?$/) { reject(); return "" }
  return substr(text, 2, RLENGTH - 2)
}

function check_path(value) {
  if (value !~ /^([{][{]BaseURL[}][}]|[{][{]RootURL[}][}]|[{][{]Scheme[}][}]:\/\/[{][{]Hostname[}][}])([\/?]|$)/) reject()
}

# `raw` items: the text before the request line can hold annotations that change where the request goes.
function check_raw_line(text) {
  if (raw_started || text ~ /^[ \t]*$/) return
  if (text ~ /^[ \t]*@(timeout|tls-sni|once|Host)[ :]/) return
  raw_started = 1
  if (text !~ /^[ \t]*[A-Za-z]+ /) reject()
}

# A value after `key:` or `- `. `column` is where its node starts; a block scalar must be indented deeper.
function value_of(text, column, is_path, is_raw,    plain) {
  if (text ~ /^[|>][+-]?[1-9]?[+-]?( +#.*)? *$/) {
    if (is_path || text ~ /^[|>][+-]?[1-9]/) { reject(); return }
    in_block = 1; block_parent = column; block_indent = -1; block_raw = is_raw; raw_started = 0
    return
  }
  if (text ~ /^\[/) {
    # A list on one line may hold plain values only, and paths are never written that way.
    if (is_path || is_raw || text ~ /[{}]|\\[xuU]/ || text !~ /\] *( #.*)?$/) reject()
    return
  }
  plain = scalar(text)
  if (is_path) check_path(plain)
  # A one-line raw request: only the plain form can be judged.
  if (is_raw) { raw_started = 0; check_raw_line(plain) }
}

FNR == 1 { rejected = in_block = in_info = in_variables = 0; list_column = payload_column = -1; list = "" }
rejected { next }
{
  sub(/\r$/, "")
  lower = tolower($0)
  # Other line breaks of YAML, a byte order mark, and an escaped @.
  if (/\r|\302\205|\342\200[\250\251]|\357\273\277/ || lower ~ /\\(x40|u0040|u00000040)/) { reject(); next }
  if (lower ~ /@host[ \t]*:/ && !/^[ \t]*@Host: *(https?:\/\/|[{][{]Scheme[}][}]:\/\/)?[{][{]Hostname[}][}] *$/) { reject(); next }
  # A request body may hold any text; a flow script and the structure may not name these.
  if ((!in_info || /^[^ ]/) && (!in_block || block_parent == 0)) {
    if (/["\047`](BaseURL|RootURL|Hostname|Scheme)["\047`]/ || /(^|[^A-Za-z_])require([^A-Za-z_]|$)|is(UDP)?PortOpen/) { reject(); next }
  }
}
in_block {
  if (/^ *$/) next
  column = indent_of($0)
  if (block_indent < 0 && column > block_parent) block_indent = column
  if (block_indent >= 0 && column >= block_indent) {
    if (block_raw) check_raw_line($0)
    next
  }
  in_block = 0
}
/^ *(#.*)?$/ { next }
# A list may start in the same column as its key, but `info` has none.
in_info && /^-/ { reject(); next }
/^[^ ]/ && !/^- / {
  in_info = 0; list_column = payload_column = -1; list = ""
  in_variables = /^variables:/
  if (!/^(id|info|variables|flow|http):( |$)/) { reject(); next }
  if (/^info:/) {
    if (!/^info: *$/) reject()
    in_info = 1
    next
  }
  if (/^(http|variables):/ && !/^(http|variables): *$/) { reject(); next }
}
# Nothing under `info` makes a request, and only an unindented line ends it.
in_info { next }
{
  column = indent_of($0)
  text = substr($0, column + 1)
  if (list_column >= 0 && (column < list_column || (column == list_column && text !~ /^- /))) { list_column = -1; list = "" }
  in_list = list_column >= 0
  dashes = 0
  while (match(text, /^- +/)) {
    column_of_dash = column
    column += RLENGTH
    text = substr(text, RLENGTH + 1)
    dashes++
  }
  if (in_list) {
    # Every line of a path or raw list is one `- item`.
    if (dashes != 1) { reject(); next }
    value_of(text, column_of_dash, list == "path", list == "raw")
    next
  }
  if (match(text, /^[A-Za-z0-9_.-]+ *:( +|$)/)) {
    key = text
    sub(/ *:.*$/, "", key)
    text = substr(text, RLENGTH + 1)
    if (key ~ /^(BaseURL|RootURL|Hostname|Scheme|self-contained)$/) { reject(); next }
    if (column <= payload_column) payload_column = -1
    # Below `payloads` and `variables` a key is the name of a value, whatever it is called.
    if (in_variables || payload_column >= 0) {
      if (text != "" && text !~ /^#/) value_of(text, column, 0, 0)
      next
    }
    if (text == "" || text ~ /^#/) {
      if (key == "payloads") payload_column = column
      if (key == "path" || key == "raw") { list = key; list_column = column }
      next
    }
    # Both keys take a list, never a single value.
    if (key == "path" || key == "raw") { reject(); next }
    if (key == "name" && text ~ /(BaseURL|RootURL|Hostname|Scheme)/) { reject(); next }
    value_of(text, column, 0, 0)
    next
  }
  if (dashes != 1) { reject(); next }
  value_of(text, column_of_dash, 0, 0)
}
