//! `scripts/unsafe-templates.awk`, which decides at image build which nuclei templates are safe to run: hostile
//! templates must be named, ordinary ones must not. It needs an `awk`, which every build host and CI runner has.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const HEAD: &str = "id: CVE-2020-1\n\ninfo:\n  name: x\n  description: |\n    path: anything, @here\n  tags: cve\n\n";

/// Whether the filter drops a template made of [`HEAD`] and `body`.
fn dropped(body: &str) -> bool {
    dropped_file(&format!("{HEAD}{body}"))
}

fn dropped_file(text: &str) -> bool {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = format!("template-{}.yaml", NEXT.fetch_add(1, Ordering::Relaxed));
    let template = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&template, text).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/unsafe-templates.awk");
    let output = Command::new("awk")
        .env("LC_ALL", "C")
        .arg("-f")
        .arg(script)
        .arg(&template)
        .output()
        .unwrap();
    std::fs::remove_file(&template).unwrap();
    assert!(output.status.success(), "{output:?}");
    let named = String::from_utf8(output.stdout).unwrap();
    assert!(named.lines().count() <= 1, "{named}");
    !named.is_empty()
}

/// Whether `scripts/intrusive-templates.awk` denies `text`, by the id list or by its rules.
fn denied(text: &str) -> bool {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = format!("intrusive-{}.yaml", NEXT.fetch_add(1, Ordering::Relaxed));
    let template = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&template, text).unwrap();
    let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts");
    let mut ids = std::ffi::OsString::from("ids=");
    ids.push(scripts.join("denied-templates.txt"));
    let output = Command::new("awk")
        .env("LC_ALL", "C")
        .arg("-v")
        .arg(ids)
        .arg("-f")
        .arg(scripts.join("intrusive-templates.awk"))
        .arg(&template)
        .output()
        .unwrap();
    std::fs::remove_file(&template).unwrap();
    assert!(output.status.success(), "{output:?}");
    !output.stdout.is_empty()
}

fn tagged(id: &str, tags: &str, body: &str) -> String {
    format!("id: {id}\n\ninfo:\n  name: x\n  tags: {tags}\n\nhttp:\n{body}")
}

const GET: &str = "  - method: GET\n    path:\n      - \"{{BaseURL}}/?uid=1\"\n";

#[test]
fn named_templates_are_denied_whatever_they_say() {
    for id in [
        "CVE-2022-22965",
        "spring4shell-cve-2022-22965",
        "redis-cve-2022-0543-sandbox-escape",
        "CVE-2022-0543",
        "open-proxy-external",
        "CVE-2024-5276",
        "cve-2018-19410",
    ] {
        assert!(denied(&tagged(id, "cve", GET)), "{id}");
    }
    assert!(!denied(&tagged("CVE-2021-1", "cve,xss", GET)));
    let org = GET.replace("uid=1", "orgId=1");
    assert!(!denied(&tagged("CVE-2021-1", "cve,xss", &org)));
}

#[test]
fn excluded_tags_are_the_ones_nuclei_is_given() {
    for tag in limes_scanners::NUCLEI_EXCLUDED_TAGS {
        assert!(denied(&tagged("x", &format!("cve,{tag}"), GET)), "{tag}");
        let quoted = format!("\"{}\"", tag.to_uppercase());
        assert!(denied(&tagged("x", &quoted, GET)), "{tag}");
    }
    assert!(denied("id: x\ninfo:\n  tags:\n    - cve\nhttp:\n"));
}

#[test]
fn templates_that_write_or_run_something_are_denied() {
    for body in [
        "  - method: PUT\n",
        "  - method: \"DELETE\"\n",
        "  - raw:\n      - |\n        PATCH /api/x HTTP/1.1\n",
        "  - raw:\n      - |\n        Content-Disposition: form-data; name=\"f\"; filename=\"a.jsp\"\n",
        "    matchers:\n      - type: regex\n        regex:\n          - \"uid=[0-9]+.*gid=[0-9]+\"\n",
        "    matchers:\n      - type: regex\n        regex:\n          - 'uid=\\d+'\n",
        "    matchers:\n      - type: dsl\n        dsl:\n          - 'duration>=6'\n",
    ] {
        assert!(denied(&tagged("x", "cve", body)), "{body}");
    }
}

#[test]
fn the_content_rules_see_through_case_quoting_and_templating() {
    for body in [
        "  - method: put\n",
        "  - method: 'Delete'\n",
        "  - raw:\n      - |\n        patch /api/x HTTP/1.1\n",
        "  - raw:\n      - \"PUT /api/x HTTP/1.1\"\n",
        "  - raw:\n      - 'DELETE {{BaseURL}}/x HTTP/1.1'\n",
        "  - raw:\n      - |\n        content-disposition: form-data; FileName=\"a.jsp\"\n",
        "    matchers:\n      - type: regex\n        regex:\n          - \"UID=[0-9]+\"\n          - \"GID=[0-9]+\"\n",
        "    matchers:\n      - type: dsl\n        dsl:\n          - 'duration>6'\n",
        "    matchers:\n      - type: dsl\n        dsl:\n          - 'duration_1 >= 6'\n",
        "    matchers:\n      - type: dsl\n        dsl:\n          - 'Duration_2>5'\n",
        "  - method: \"{{method}}\"\n",
        "  - method: '{{verb}}'\n",
    ] {
        assert!(denied(&tagged("x", "cve", body)), "{body}");
    }
}

#[test]
fn ordinary_templates_are_kept() {
    for body in [
        "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n      - '{{BaseURL}}/a?b=c'\n      # comment\n      - \"{{RootURL}}?x\"\n\n    matchers:\n      - type: status\n        status: [200, 302]\n",
        "http:\n- method: GET\n  path:\n  - \"{{Scheme}}://{{Hostname}}/x\"\n  headers:\n    Host: \"{{Hostname}}\"\n",
        "http:\n  - path:\n      - \"{{BaseURL}}/x\" # why\n    method: GET\n",
        "flow: http(1) && http(2)\nvariables:\n  path: \"/a\"\nhttp:\n  - raw:\n      - |\n        @timeout: 20s\n        @Host: {{Hostname}}\n        POST /x HTTP/1.1\n        Host: {{Hostname}}\n\n        path: http://elsewhere.example/\n        {\"a\": \"mail@host.example\"}\n      - |+\n        GET / HTTP/1.1\n\n    unsafe: true\n    payloads:\n      path:\n        - /a\n",
    ] {
        assert!(!dropped(body), "{body}");
        assert!(!dropped(&body.replace('\n', "\r\n")), "CRLF: {body}");
    }
}

#[test]
fn paths_that_leave_the_service_are_dropped() {
    for target in [
        "http://evil.example/",
        "{{BaseURL}}:9200/x",
        "{{BaseURL}}.evil.example/",
        "{{BaseURL}}@evil.example/",
        "{{BaseURL}}{{path}}",
        "{{BaseURL}}#x",
        "{{BaseURL}}\\\\x",
        "{{ BaseURL }}/x",
        "{{Host}}:4040/",
        "{{Scheme}}://{{Hostname}}:81/",
        "{{Scheme}}://{{Host}}/",
        "{{url}}",
        "",
    ] {
        // The layouts YAML allows for one and the same list.
        for body in [
            format!("http:\n  - method: GET\n    path:\n      - \"{target}\"\n"),
            format!("http:\n  - method: GET\n    path:\n    - \"{target}\"\n"),
            format!("http:\n  - method: GET\n    path:\n               -    \"{target}\"\n"),
            format!("http:\n  - path:\n      - \"{target}\"\n    method: GET\n"),
            format!("http:\n  -   path:\n      - '{target}'\n      method: GET\n"),
            format!(
                "http:\n- method: GET\n  path:\n  - \"{{{{BaseURL}}}}/ok\"\n\n  # x\n  - \"{target}\"\n"
            ),
            format!("http:\n  - method: GET\n    path : # x\n      - \"{target}\"\n"),
            format!(
                "http:\n  - payloads:\n      a:\n        - b\n    path:\n      - \"{target}\"\n"
            ),
            format!(
                "http:\n  - payloads:\n      a:\n        - b\n  - path:\n      - \"{target}\"\n"
            ),
        ] {
            assert!(dropped(&body), "{body}");
        }
    }
}

#[test]
fn yaml_the_filter_does_not_understand_is_dropped() {
    let evil = "http://evil.example/";
    for body in [
        format!("http:\n  - method: GET\n    path: [\"{evil}\"]\n"),
        "http:\n  - method: GET\n    path: [\"{{BaseURL}}/x\"]\n".to_owned(),
        format!("http:\n  - method: GET\n    path:\n      [\"{evil}\"]\n"),
        format!("http:\n  - {{method: GET, path: [\"{evil}\"]}}\n"),
        format!("http: [{{method: GET, path: [\"{evil}\"]}}]\n"),
        format!("http:\n  - method: GET\n    \"path\":\n      - \"{evil}\"\n"),
        format!("http:\n  - method: GET\n    'path':\n      - \"{evil}\"\n"),
        format!("http:\n  - method: GET\n    \"p\\x61th\":\n      - \"{evil}\"\n"),
        format!("http:\n  - method: GET\n    ? path\n    :\n      - \"{evil}\"\n"),
        format!("http:\n  - method: GET\n    !!str path:\n      - \"{evil}\"\n"),
        format!("http:\n  - method: GET\n    path: &a\n      - \"{evil}\"\n"),
        "http:\n  - method: GET\n    path: *a\n".to_owned(),
        "http:\n  - <<: *a\n    method: GET\n".to_owned(),
        "http:\n  - method: GET\n    path:\n      - *a\n".to_owned(),
        format!("http:\n  - method: GET\n    path:\n      - |\n        {evil}\n"),
        format!("http:\n  - method: GET\n    path:\n      -\n        {evil}\n"),
        format!("http:\n  - method: GET\n    path:\n      - - \"{evil}\"\n"),
        format!("http:\n  - method: GET\n\tpath:\n      - \"{evil}\"\n"),
        // The path hides behind a line break only YAML knows, or in what only a wrong reading takes for a string.
        format!("http:\n  - method: GET # x\r    path: [\"{evil}\"]\n"),
        format!("http:\n  - method: GET # x\u{2028}    path: [\"{evil}\"]\n"),
        format!("http:\n  - method: GET # x\u{85}    path: [\"{evil}\"]\n"),
        format!("http:\n  - body: |2\n         x\n    path:\n      - \"{evil}\"\n"),
        format!("http:\n  - body: |\n    path:\n      - \"{evil}\"\n"),
        format!("http:\n  - body: \"a\n      b\"\n    path:\n      - \"{evil}\"\n"),
        format!("---\nhttp:\n  - path:\n      - \"{evil}\"\n"),
        format!("\"http\":\n  - path:\n      - \"{evil}\"\n"),
        format!("requests:\n  - path:\n      - \"{evil}\"\n"),
    ] {
        assert!(dropped(&body), "{body}");
    }
    assert!(dropped_file(&format!(
        "id: x\ninfo: {{name: x}}\nhttp:\n  - path:\n      - \"{evil}\"\n"
    )));
}

#[test]
fn other_ways_to_another_host_are_dropped() {
    let raw = |lines: &str| format!("http:\n  - raw:\n      - |\n        {lines}\n");
    let get = "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n";
    assert!(!dropped(get) && !dropped(&raw("GET / HTTP/1.1")));
    for body in [
        raw("@Host: https://evil.example\n        GET / HTTP/1.1"),
        raw("@Host: {{Hostname}}:81\n        GET / HTTP/1.1"),
        raw("@host: {{Host}}\n        GET / HTTP/1.1"),
        raw("@tls-sni: x\n\n        @Host:evil.example\n        GET / HTTP/1.1"),
        // nuclei looks for the annotation in the whole request, after the variables are replaced.
        raw("POST / HTTP/1.1\n\n        @Host: http://evil.example"),
        raw("{{p}}\n        GET / HTTP/1.1"),
        format!("{get}    payloads:\n      p:\n        - \"a\\n@Host: http://evil.example\"\n"),
        format!("{get}    payloads:\n      p:\n        - \"\\x40Host: http://evil.example\"\n"),
        format!("{get}    payloads:\n      p:\n        - \"@\\u0048ost: http://evil.example\"\n"),
        "http:\n  - raw: |\n      GET / HTTP/1.1\n".to_owned(),
        // A redefined base variable.
        format!("{get}    payloads:\n      BaseURL:\n        - http://evil.example\n"),
        format!("variables:\n  Hostname: evil.example\n{get}"),
        format!("{get}    extractors:\n      - type: regex\n        name: BaseURL\n"),
        format!("flow: |\n  set('BaseURL', 'http://evil.example'); http(1);\n{get}"),
        // Other protocols and scripts.
        format!("flow: |\n  const n = require('nuclei/net'); http(1);\n{get}"),
        format!("flow: isPortOpen('evil.example', '80') && http(1)\n{get}"),
        format!("self-contained: true\n{get}"),
        format!("{get}tcp:\n  - host:\n      - evil.example:80\n"),
        format!("{get}javascript:\n  - code: x\n"),
    ] {
        assert!(dropped(&body), "{body}");
    }
}

/// Whether `scripts/protocol-templates.awk` drops a `protocol` template with these lines under the protocol key.
fn protocol_dropped(protocol: &str, body: &str) -> bool {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = format!("protocol-{}.yaml", NEXT.fetch_add(1, Ordering::Relaxed));
    let template = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let head = "id: x\n\ninfo:\n  name: x\n  description: |\n    trace: me\n  tags: x\n";
    std::fs::write(&template, format!("{head}\n{protocol}:\n{body}")).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/protocol-templates.awk");
    let output = Command::new("awk")
        .env("LC_ALL", "C")
        .arg("-v")
        .arg(format!("protocol={protocol}"))
        .arg("-f")
        .arg(script)
        .arg(&template)
        .output()
        .unwrap();
    std::fs::remove_file(&template).unwrap();
    assert!(output.status.success(), "{output:?}");
    !output.stdout.is_empty()
}

#[test]
fn dns_and_ssl_templates_that_stay_on_the_target_are_kept() {
    for (protocol, body) in [
        (
            "dns",
            "  - name: \"{{FQDN}}\"\n    type: TXT\n    matchers:\n      - type: word\n        name: \"a: b\"\n        words:\n          - \"v=spf1\"\n",
        ),
        ("dns", "  - name: \"_dmarc.{{FQDN}}\"\n    type: TXT\n"),
        (
            "dns",
            "  - name: \"{{selector}}._domainkey.{{FQDN}}\"\n    type: TXT\n    payloads:\n      selector:\n        - default\n",
        ),
        (
            "ssl",
            "  - address: \"{{Host}}:{{Port}}\"\n    min_version: tls10\n    matchers:\n      - type: dsl\n        dsl:\n          - \"expired == true\"\n\n  - address: '{{Host}}:{{Port}}'\n",
        ),
    ] {
        assert!(!protocol_dropped(protocol, body), "{body}");
    }
}

#[test]
fn dns_and_ssl_templates_that_could_go_elsewhere_are_dropped() {
    let dns = "  - name: \"{{FQDN}}\"\n";
    let ssl = "  - address: \"{{Host}}:{{Port}}\"\n";
    for (protocol, body) in [
        ("dns", "  - name: \"evil.example\"\n".to_owned()),
        ("dns", "  - name: \"{{FQDN}}.evil.example\"\n".to_owned()),
        ("dns", "  - name: \"{{RDN}}\"\n".to_owned()),
        ("dns", "  - type: A\n".to_owned()),
        ("dns", format!("{dns}    resolvers:\n      - 203.0.113.1\n")),
        ("dns", format!("{dns}    trace: true\n")),
        ("dns", format!("{dns}    \"resolvers\": [203.0.113.1]\n")),
        ("dns", format!("{dns}  - name: evil.example\n")),
        ("dns", format!("{dns}    name: evil.example\n")),
        (
            "dns",
            format!("{dns}    payloads:\n      FQDN:\n        - evil.example\n"),
        ),
        (
            "dns",
            format!(
                "{dns}    matchers:\n      - type: dsl\n        dsl:\n          - 'resolve(\"evil.example\")'\n"
            ),
        ),
        (
            "dns",
            format!("{dns}tcp:\n  - host:\n      - evil.example:80\n"),
        ),
        ("dns", format!("{dns}flow: dns(1)\n")),
        ("dns", "  - {name: evil.example}\n".to_owned()),
        ("ssl", "  - address: \"{{Host}}:541\"\n".to_owned()),
        ("ssl", "  - address: \"evil.example:{{Port}}\"\n".to_owned()),
        ("ssl", format!("{ssl}  - address: \"{{{{Host}}}}:22\"\n")),
        (
            "ssl",
            format!("{ssl}    matchers:\n      - address: evil.example:443\n"),
        ),
        ("ssl", format!("{ssl}    matchers: [{{type: word}}]\n")),
        ("ssl", dns.to_owned()),
    ] {
        assert!(protocol_dropped(protocol, &body), "{body}");
    }
}

#[test]
fn a_reviewed_template_is_kept_only_with_the_content_that_was_reviewed() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("allowed");
    std::fs::create_dir_all(root.join("http")).unwrap();
    std::fs::write(root.join("http/a.yaml"), "reviewed\n").unwrap();
    let sum = Command::new("sha256sum")
        .arg("http/a.yaml")
        .current_dir(&root)
        .output()
        .unwrap();
    let list = root.join("list.txt");
    std::fs::write(&list, [b"# a comment\n".as_slice(), &sum.stdout].concat()).unwrap();
    let dropped = root.join("dropped");
    let other = format!("{}/http/b.yaml\n", root.display());
    let run = || {
        std::fs::write(&dropped, format!("{}/http/a.yaml\n{other}", root.display())).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/allow-templates.sh");
        Command::new("bash")
            .args([&script, &list, &root, &dropped])
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(run());
    assert_eq!(std::fs::read_to_string(&dropped).unwrap(), other);
    std::fs::write(root.join("http/a.yaml"), "changed\n").unwrap();
    assert!(!run());
}

#[test]
fn only_reviewed_out_of_band_templates_stay_in_the_bundle() {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("out-of-band");
    let _ = std::fs::remove_dir_all(&directory);
    let bundle = directory.join("bundle");
    std::fs::create_dir_all(bundle.join("http")).unwrap();
    std::fs::create_dir_all(bundle.join("custom")).unwrap();
    let write = |name: &str, text: &str| std::fs::write(bundle.join(name), text).unwrap();
    write("http/listed.yaml", "url: '{{interactsh-url}}'\n");
    let sum = Command::new("sha256sum")
        .arg("http/listed.yaml")
        .current_dir(&bundle)
        .output()
        .unwrap();
    let list = directory.join("list.txt");
    std::fs::write(&list, [b"# a comment\n".as_slice(), &sum.stdout].concat()).unwrap();
    write("http/unlisted.yaml", "url: '{{interactsh-url}}'\n");
    // The same content elsewhere is not the reviewed template.
    write("custom/copy.yaml", "url: '{{interactsh-url}}'\n");
    write("custom/words.yaml", "words: ['Interactsh Server']\n");
    write("http/plain.yaml", "path: /\n");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/oob-templates.sh");
    let run = || {
        Command::new("bash")
            .args([&script, &list, &bundle])
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(run());
    let kept = |name: &str| bundle.join(name).is_file();
    // The reviewed one moves to the folder of the out-of-band pass.
    assert!(kept("oob/http/listed.yaml") && kept("http/plain.yaml"));
    assert!(!kept("http/listed.yaml") && kept(".oob-reviewed"));
    for gone in [
        "http/unlisted.yaml",
        "custom/copy.yaml",
        "custom/words.yaml",
    ] {
        assert!(!kept(gone), "{gone}");
    }
    write("http/listed.yaml", "changed\n");
    assert!(!run());
    // Nor may any other file name a callback server.
    write("http/listed.yaml", "url: '{{interactsh-url}}'\n");
    assert!(run());
    write("http/listed.yaml", "url: '{{interactsh-url}}'\n");
    write("payloads.txt", "http://x.interactsh.com\n");
    assert!(!run());
}
