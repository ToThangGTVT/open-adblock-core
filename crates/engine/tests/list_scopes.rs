use openadblock_engine::filter::{Context, Rules};

fn check(rules: &Rules, url: &str) -> Option<bool> {
    let domain = url.split('/').nth(2).unwrap();
    rules
        .check(
            domain,
            &Context {
                url,
                source: "https://site.test/",
                kind: "script",
                method: "GET",
            },
            &[],
        )
        .map(|m| m.blocked)
}

#[test]
fn dns_and_browser_lists_do_not_mix() {
    let rules = Rules::compile_lists(
        "||dns.test^\n0.0.0.0 hosts.test\nsite.test##.dns-banner",
        "! Title: browser\n[Adblock Plus 2.0]\n||ads.test^\nsite.test##.banner\n/mellow.test^$script\n||bapi-*.track.test^\n||192.0.2.7^\n/^https:\\/\\/rx\\.test\\/ad/$script",
        "||custom.test^",
    );
    assert!(rules.report.errors.is_empty());
    assert_eq!(rules.report.ignored, 1, "a DNS list cannot hide elements");

    // DNS lists answer DNS (and keep applying to decrypted requests of those domains).
    assert!(rules.lookup("dns.test").unwrap().blocked);
    assert!(rules.lookup("hosts.test").unwrap().blocked);
    assert_eq!(check(&rules, "https://dns.test/x.js"), Some(true));
    // Browser lists never block a DNS answer, only decrypted requests.
    assert!(rules.lookup("ads.test").is_none());
    assert_eq!(check(&rules, "https://ads.test/x.js"), Some(true));
    assert_eq!(
        check(&rules, "https://cdn.test/mellow.test/a.js"),
        Some(true)
    );
    assert_eq!(check(&rules, "https://bapi-eu.track.test/e"), Some(true));
    assert_eq!(check(&rules, "https://192.0.2.7/a.js"), Some(true));
    assert_eq!(check(&rules, "https://rx.test/ad.js"), Some(true));
    assert_eq!(check(&rules, "https://cdn.test/app.js"), None);
    // User rules apply everywhere.
    assert!(rules.lookup("custom.test").unwrap().blocked);

    let page = rules.cosmetic_page("site.test");
    assert!(page.css.contains(".banner"));
    assert!(!page.css.contains(".dns-banner"));

    // The old single-text form still applies everywhere.
    let mixed = Rules::compile("||ads.test^\nsite.test##.banner", "");
    assert!(mixed.lookup("ads.test").unwrap().blocked);
    assert!(mixed.cosmetic_page("site.test").css.contains(".banner"));
}

#[test]
fn files_compile_like_their_text_and_a_missing_one_keeps_the_rules() {
    use openadblock_engine::{api, filter};
    let folder = std::env::temp_dir().join(format!("openadblock-lists-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let write = |name: &str, bytes: &[u8]| {
        let path = folder.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    // CRLF, invalid UTF-8 in a comment, and no newline at the end of the first list.
    let hosts = write("hosts.txt", b"# \xff\r\n0.0.0.0 ads.test\r\n||last.test^");
    let more = write("more.txt", b"||more.test^\n##.banner\n");
    let browser = write(
        "browser.txt",
        "! tiếng Việt\n||site.test/ads/*\n##.ad\n".as_bytes(),
    );
    let lists = |dns: &[&std::path::Path]| {
        serde_json::json!({ "dns": dns, "browser": [&browser] }).to_string()
    };
    let text = |path| String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned();
    let from_text = api::replace_rules(
        &format!("{}\n{}", text(&hosts), text(&more)),
        &text(&browser),
        "@@||ok.test^",
        false,
    );
    let from_files = api::replace_rule_files(&lists(&[&hosts, &more]), "@@||ok.test^", false);
    assert_eq!(from_files, from_text);
    assert!(from_files.contains(r#""applied":false"#));

    let report = api::replace_rule_files(&lists(&[&hosts, &more]), "", true);
    assert!(report.contains(r#""applied":true"#), "{report}");
    let missing = folder.join("missing.txt");
    let report = api::replace_rule_files(&lists(&[&missing]), "", true);
    assert!(report.starts_with(r#"{"error":"missing.txt: "#), "{report}");
    assert!(api::replace_rule_files("not json", "", true).contains("error"));
    for domain in ["ads.test", "last.test", "more.test"] {
        assert!(
            filter::current().lookup(domain).unwrap().blocked,
            "{domain}"
        );
    }
    filter::replace("", "");
    std::fs::remove_dir_all(folder).unwrap();
}
