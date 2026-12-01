//! Tests for basic expressions for Cloudflare Rules
//!
//! These tests ensure that normal expressions can be parsed correctly.

use cloudflare_rules::{Phase, SCHEMES};

#[track_caller]
fn assert_can_parse(expr: &str) {
    assert_can_parse_phase(Phase::Maximum, expr);
}

#[track_caller]
fn assert_can_parse_phase(phase: Phase, expr: &str) {
    SCHEMES
        .get(&phase)
        .expect("SCHEMES is always set")
        .parse(expr)
        .expect("All wirefilter rules in the test must be valid expressions.");
}

#[test]
fn test_coalesce_function() {
    // https://developers.cloudflare.com/changelog/post/2026-10-01-coalesce-function/
    assert_can_parse(
        r#"http.request.uri.path eq coalesce(http.request.uri.args["expected_path"][0], "/")"#,
    );
}

#[test]
fn test_dynamic_values() {
    // https://developers.cloudflare.com/changelog/post/2026-10-01-dynamic-comparison-values/
    assert_can_parse(r#"http.request.uri.path ne raw.http.request.uri.path"#);

    // https://developers.cloudflare.com/ruleset-engine/rules-language/operators/#compare-dynamic-values
    assert_can_parse(r#"http.request.uri.path ne raw.http.request.uri.path"#);
    assert_can_parse(r#"len(http.request.uri.path) gt len(http.request.uri.query)"#);

    // https://developers.cloudflare.com/ruleset-engine/rules-language/values/#missing-values
    assert_can_parse(r#"http.request.uri.args["first"][0] eq http.request.uri.args["second"][0]"#);
    assert_can_parse(
        r#"coalesce(http.request.uri.args["first"][0], "") eq http.request.uri.args["second"][0]"#,
    );
}

#[test]
fn test_map_examples() {
    // https://developers.cloudflare.com/ruleset-engine/rules-language/values/#examples-1
    assert_can_parse(r#"all(len(http.request.uri.args["filter"][*])[*] in {3 4})"#);
    assert_can_parse(r#"all(not len(http.request.uri.args["filter"][*])[*] in {3 4})"#);
    assert_can_parse(r#"len(http.request.uri.args["filter"]) >= 0"#);
    assert_can_parse(r#"not len(http.request.uri.args["order"]) >= 0"#);
}

#[test]
fn test_hash_functions() {
    // https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#md5
    assert_can_parse_phase(
        Phase::HttpResponseHeadersTransform,
        r#"md5(http.request.uri.path) eq """#,
    );
    assert_can_parse_phase(
        Phase::HttpResponseHeadersTransform,
        r#"encode_base64(md5(http.request.uri.path)) eq """#,
    );
    // https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#sha1
    assert_can_parse_phase(
        Phase::HttpResponseHeadersTransform,
        r#"sha1(http.request.uri.path) eq """#,
    );
    // https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#sha256
    assert_can_parse_phase(
        Phase::HttpResponseHeadersTransform,
        r#"sha256(http.request.uri.path) eq """#,
    );
    // https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#sha512
    assert_can_parse_phase(
        Phase::HttpResponseHeadersTransform,
        r#"sha512(http.request.uri.path) eq """#,
    );
}

#[test]
fn test_new_functions() {
    // https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#encode_hex
    assert_can_parse_phase(
        Phase::HttpRequestFirewallCustom,
        r#"encode_hex(http.request.uri.path) eq """#,
    );

    // https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#format_date
    assert_can_parse_phase(
        Phase::HttpRequestTransform,
        r#"format_date(http.request.timestamp.sec, "%Y%m%d") eq """#,
    );
    assert_can_parse_phase(
        Phase::HttpRequestLateTransform,
        r#"format_date(http.request.timestamp.sec, "%Y%m%d") eq """#,
    );
    assert_can_parse_phase(
        Phase::HttpResponseHeadersTransform,
        r#"format_date(http.request.timestamp.sec, "%Y%m%d") eq """#,
    );

    // https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#hmac_sha256
    assert_can_parse_phase(
        Phase::HttpRequestLateTransform,
        r#"hmac_sha256("message", "key") eq """#,
    );
    assert_can_parse_phase(
        Phase::HttpResponseHeadersTransform,
        r#"hmac_sha256("message", "key") eq """#,
    );
    assert_can_parse_phase(
        Phase::HttpRequestLateTransform,
        r#"hmac_md5("message", "key") eq """#,
    );
    assert_can_parse_phase(
        Phase::HttpRequestLateTransform,
        r#"hmac_sha1("message", "key") eq """#,
    );
    assert_can_parse_phase(
        Phase::HttpRequestLateTransform,
        r#"hmac_sha512("message", "key") eq """#,
    );
    // https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#sign_sigv4_hmac_sha256
    assert_can_parse_phase(
        Phase::HttpRequestLateTransform,
        r#"sign_sigv4_hmac_sha256("input", "secret", 0, "region", "service", "AWS4", "aws4_request") eq """#,
    );
    assert_can_parse_phase(
        Phase::HttpResponseHeadersTransform,
        r#"sign_sigv4_hmac_sha256("input", "secret", 0, "region", "service", "AWS4", "aws4_request") eq """#,
    );

    assert!(
        SCHEMES[&Phase::HttpRequestFirewallCustom]
            .parse(r#"hmac_sha256("message", "key") eq """#)
            .is_err()
    );
    assert!(
        SCHEMES[&Phase::HttpRequestFirewallCustom]
            .parse(r#"format_date(0, "%Y") eq """#)
            .is_err()
    );
}
