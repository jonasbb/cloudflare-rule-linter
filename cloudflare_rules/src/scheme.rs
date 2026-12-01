// Transform functions implementations

use crate::phase::Phase;
use std::collections::HashMap;
use std::sync::LazyLock;
use strum::IntoEnumIterator as _;
use wirefilter::{Scheme, Type};

#[derive(Debug, PartialEq, Eq, Clone, serde::Serialize, serde::Deserialize)]
pub struct NumList {}

impl wirefilter::ListDefinition for NumList {
    fn new_matcher(&self) -> Box<dyn wirefilter::ListMatcher> {
        unreachable!("Only necessary for compilation of the NumList list definition")
    }

    fn deserialize_matcher<'de>(
        &self,
        _: Type,
        _deserializer: &mut dyn erased_serde::Deserializer<'de>,
    ) -> Result<Box<dyn wirefilter::ListMatcher>, erased_serde::Error> {
        unreachable!("Only necessary for compilation of the NumList list definition")
    }
}

#[derive(Debug, PartialEq, Eq, Clone, serde::Serialize, serde::Deserialize)]
pub struct IpList {}

impl wirefilter::ListDefinition for IpList {
    fn new_matcher(&self) -> Box<dyn wirefilter::ListMatcher> {
        unreachable!("Only necessary for compilation of the IpList list definition")
    }

    fn deserialize_matcher<'de>(
        &self,
        _: Type,
        _deserializer: &mut dyn erased_serde::Deserializer<'de>,
    ) -> Result<Box<dyn wirefilter::ListMatcher>, erased_serde::Error> {
        unreachable!("Only necessary for compilation of the IpList list definition")
    }
}

/// Generate the default scheme matching the one Cloudflare uses
///
/// This includes fields, functions, and lists.
pub(crate) fn build_scheme(phase: Phase) -> Scheme {
    let mut builder = wirefilter::SchemeBuilder::new();

    // The JWT validation environment does not have any normal functions, just the special ones
    if matches!(
        phase,
        Phase::HttpRequestApiGatewayEarly | Phase::HttpRequestApiGatewayLate | Phase::Maximum
    ) {
        builder
            .add_function(
                "is_jwt_present",
                wirefilter::functions::IsJwtPresentFunction {},
            )
            .unwrap();
        builder
            .add_function("is_jwt_valid", wirefilter::functions::IsJwtValidFunction {})
            .unwrap();
    }

    // Add custom lists
    if !matches!(
        phase,
        Phase::HttpRequestApiGatewayEarly | Phase::HttpRequestApiGatewayLate
    ) {
        builder.add_list(Type::Int, NumList {}).unwrap();
        builder.add_list(Type::Ip, IpList {}).unwrap();

        // Add standard functions
        if matches!(
            phase,
            Phase::HttpCustomErrors | Phase::HttpRatelimit | Phase::Maximum
        ) {
            builder
                .add_function("cidr", wirefilter::functions::CIDRFunction {})
                .unwrap();
            builder
                .add_function("cidr6", wirefilter::functions::CIDR6Function {})
                .unwrap();
        }
        builder
            .add_function("coalesce", wirefilter::functions::CoalesceFunction {})
            .unwrap();
        builder
            .add_function("concat", wirefilter::ConcatFunction {})
            .unwrap();
        builder
            .add_function("encode_hex", wirefilter::functions::EncodeHexFunction {})
            .unwrap();
        if matches!(
            phase,
            Phase::HttpRequestFirewallCustom
                | Phase::HttpRatelimit
                | Phase::HttpRatelimitCountingExpression
                | Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function(
                    "decode_base64",
                    wirefilter::functions::DecodeBase64Function {},
                )
                .unwrap();
        }
        if matches!(
            phase,
            Phase::HttpRequestLateTransform | Phase::HttpResponseHeadersTransform | Phase::Maximum
        ) {
            builder
                .add_function(
                    "encode_base64",
                    wirefilter::functions::EncodeBase64Function {},
                )
                .unwrap();
        }
        if matches!(
            phase,
            Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function("format_date", wirefilter::functions::FormatDateFunction {})
                .unwrap();
        }
        builder
            .add_function("ends_with", wirefilter::functions::EndsWithFunction {})
            .unwrap();
        if matches!(
            phase,
            Phase::HttpCustomErrors
                | Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function("join", wirefilter::functions::JoinFunction {})
                .unwrap();
        }
        builder
            .add_function("has_key", wirefilter::functions::HasKeyFunction {})
            .unwrap();
        builder
            .add_function("has_value", wirefilter::functions::HasValueFunction {})
            .unwrap();
        builder
            .add_function(
                "hash_in_range",
                wirefilter::functions::HashInRangeFunction {},
            )
            .unwrap();
        if matches!(
            phase,
            Phase::HttpRequestLateTransform | Phase::HttpResponseHeadersTransform | Phase::Maximum
        ) {
            builder
                .add_function("hmac_md5", wirefilter::functions::HmacMd5Function {})
                .unwrap();
            builder
                .add_function("hmac_sha1", wirefilter::functions::HmacSha1Function {})
                .unwrap();
            builder
                .add_function("hmac_sha256", wirefilter::functions::HmacSha256Function {})
                .unwrap();
            builder
                .add_function("hmac_sha512", wirefilter::functions::HmacSha512Function {})
                .unwrap();
            builder
                .add_function(
                    "sign_sigv4_hmac_sha256",
                    wirefilter::functions::SignSigv4HmacSha256Function {},
                )
                .unwrap();
        }
        builder
            .add_function("len", wirefilter::functions::LenFunction {})
            .unwrap();
        builder
            .add_function(
                "lookup_json_integer",
                wirefilter::functions::JsonLookupIntegerFunction {},
            )
            .unwrap();
        builder
            .add_function(
                "lookup_json_string",
                wirefilter::functions::JsonLookupStringFunction {},
            )
            .unwrap();
        builder
            .add_function("lower", wirefilter::functions::LowerFunction {})
            .unwrap();
        if matches!(
            phase,
            Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function("md5", wirefilter::functions::Md5Function {})
                .unwrap();
        }
        if matches!(
            phase,
            Phase::HttpRequestDynamicRedirect
                | Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function(
                    "regex_replace",
                    wirefilter::functions::RegexReplaceFunction {},
                )
                .unwrap();
        }
        builder
            .add_function(
                "remove_bytes",
                wirefilter::functions::RemoveBytesFunction {},
            )
            .unwrap();
        if matches!(phase, Phase::HttpRequestTransform | Phase::Maximum) {
            builder
                .add_function(
                    "remove_query_args",
                    wirefilter::functions::RemoveQueryArgsFunction {},
                )
                .unwrap();
        }
        if matches!(
            phase,
            Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function("sha1", wirefilter::functions::Sha1Function {})
                .unwrap();
        }
        if matches!(
            phase,
            Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function("sha256", wirefilter::functions::Sha256Function {})
                .unwrap();
        }
        if matches!(
            phase,
            Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function("sha512", wirefilter::functions::Sha512Function {})
                .unwrap();
        }
        if matches!(
            phase,
            Phase::HttpCustomErrors | Phase::HttpResponseHeadersTransform | Phase::Maximum
        ) {
            builder
                .add_function("split", wirefilter::functions::SplitFunction {})
                .unwrap();
        }
        builder
            .add_function("starts_with", wirefilter::functions::StartsWithFunction {})
            .unwrap();
        builder
            .add_function("substring", wirefilter::functions::SubstringFunction {})
            .unwrap();
        builder
            .add_function("trim", wirefilter::functions::TrimFunction {})
            .unwrap();
        builder
            .add_function("trim_end", wirefilter::functions::TrimEndFunction {})
            .unwrap();
        builder
            .add_function("trim_start", wirefilter::functions::TrimStartFunction {})
            .unwrap();
        if matches!(
            phase,
            Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function("to_string", wirefilter::functions::ToStringFunction {})
                .unwrap();
        }
        builder
            .add_function("upper", wirefilter::functions::UpperFunction {})
            .unwrap();
        builder
            .add_function("url_decode", wirefilter::functions::UrlDecodeFunction {})
            .unwrap();
        if matches!(phase, Phase::HttpRequestTransform | Phase::Maximum) {
            builder
                .add_function("uuidv4", wirefilter::functions::UUID4Function {})
                .unwrap();
        }
        if matches!(
            phase,
            Phase::HttpRequestDynamicRedirect
                | Phase::HttpRequestTransform
                | Phase::HttpRequestLateTransform
                | Phase::HttpResponseHeadersTransform
                | Phase::Maximum
        ) {
            builder
                .add_function(
                    "wildcard_replace",
                    wirefilter::functions::WildcardReplaceFunction {},
                )
                .unwrap();
        }
        builder
            .add_function(
                "is_timed_hmac_valid_v0",
                wirefilter::functions::IsTimedHmacValidV0Function {},
            )
            .unwrap();
    }

    match phase {
        Phase::Maximum => {
            add_all_fields(&mut builder, true);
        }
        Phase::HttpRequestDynamicRedirect
        | Phase::HttpRequestSanitize
        | Phase::HttpRequestTransform
        | Phase::HttpRequestApiGatewayEarly
        | Phase::HttpConfigSettings
        | Phase::HttpRequestOrigin => {
            requests_early(&mut builder, false);
        }
        Phase::HttpRequestFirewallCustom => {
            requests_early(&mut builder, false);
            requests_mid(&mut builder, false);
            phase_custom_rules(&mut builder, false);
            requests_late(&mut builder, false);
        }
        Phase::HttpRatelimit
        | Phase::HttpRequestApiGatewayLate
        | Phase::HttpRequestFirewallManaged
        | Phase::HttpRequestSbfm
        // Has access to body and waf fields
        // Technically comes after `Phase::HttpRequestRedirect`
        | Phase::HttpRequestLateTransform => {
            requests_early(&mut builder, false);
            requests_mid(&mut builder, false);
            requests_late(&mut builder, false);
        }
        Phase::HttpRequestRedirect
        | Phase::HttpRequestCacheSettings
        | Phase::HttpRequestSnippets
        | Phase::HttpRequestCloudConnector => {
            requests_early(&mut builder, false);
            requests_late(&mut builder, false);
        }

        Phase::HttpCustomErrors
        | Phase::HttpResponseHeadersTransform
        | Phase::HttpResponseCompression
        | Phase::HttpResponseFirewallManaged
        | Phase::HttpLogCustomFields => {
            requests_early(&mut builder, false);
            requests_late(&mut builder, false);
            response(&mut builder, true);
        }
        Phase::HttpRatelimitCountingExpression => {
            requests_early(&mut builder, false);
            requests_mid(&mut builder, false);
            requests_late(&mut builder, false);
            response(&mut builder, true);
        }
    }

    // Undocumented fields
    builder
        .add_field(
            "cf.api_gateway.tokens.valid",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();

    // Fraud detection
    builder
        .add_field("cf.fraud.email_risk", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.fraud.detection_ids", Type::Array(Type::Int.into()))
        .unwrap();
    builder
        .add_field("cf.fraud.detection_tags", Type::Array(Type::Bytes.into()))
        .unwrap();
    builder.add_field("cf.fraud.attack", Type::Bytes).unwrap();

    // Sequence Rules
    // https://developers.cloudflare.com/bots/additional-configurations/sequence-rules/
    if matches!(
        phase,
        Phase::HttpRequestFirewallCustom
            | Phase::HttpRatelimit
            | Phase::HttpRatelimitCountingExpression
            | Phase::HttpRequestRedirect
            | Phase::HttpRequestLateTransform
            | Phase::Maximum
    ) {
        builder
            .add_field("cf.sequence.current_op", Type::Bytes)
            .unwrap();
        builder
            .add_field("cf.sequence.previous_ops", Type::Array(Type::Bytes.into()))
            .unwrap();
        builder
            .add_field("cf.sequence.msec_since_op", Type::Map(Type::Int.into()))
            .unwrap();
    }

    builder.build()
}

/// Request metadata that is available since the beginning, e.g., hostname
fn requests_early(builder: &mut wirefilter::SchemeBuilder, #[allow(unused)] is_response: bool) {
    // GENERATED_SCHEMA_FIELDS_REQUESTS_EARLY_START
    // Standard field definitions
    // Cf Fields
    builder
        .add_field(
            "cf.appsec.request.failed_detections",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder.add_field("cf.client.bot", Type::Bool).unwrap();
    builder.add_field("cf.edge.client_tcp", Type::Bool).unwrap();
    builder
        .add_field("cf.edge.l4.delivery_rate", Type::Int)
        .unwrap();
    builder.add_field("cf.edge.server_ip", Type::Ip).unwrap();
    builder.add_field("cf.edge.server_port", Type::Int).unwrap();
    builder
        .add_field("cf.hostname.metadata", Type::Bytes)
        .unwrap();
    builder.add_field("cf.random_seed", Type::Bytes).unwrap();
    builder.add_field("cf.ray_id", Type::Bytes).unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.body.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.cookies.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.headers.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.path.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.query.undeclared_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.query.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.schema_validation.learned.violated", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.body.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.cookies.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.headers.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.path.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.query.undeclared_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.query.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.schema_validation.uploaded.violated", Type::Bool)
        .unwrap();
    builder.add_field("cf.threat_score", Type::Int).unwrap();
    builder
        .add_field("cf.timings.client_quic_rtt_msec", Type::Int)
        .unwrap();
    builder
        .add_field("cf.timings.client_tcp_rtt_msec", Type::Int)
        .unwrap();
    builder.add_field("cf.tls_cipher", Type::Bytes).unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_chain_rfc9440", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "cf.tls_client_auth.cert_chain_rfc9440_too_large",
            Type::Bool,
        )
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_fingerprint_sha1", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_fingerprint_sha256", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_dn", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_dn_legacy", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_dn_rfc2253", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_serial", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_ski", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_not_after", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_not_before", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_presented", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_revoked", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_rfc9440", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_rfc9440_too_large", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_serial", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_ski", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_subject_dn", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_subject_dn_legacy", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_subject_dn_rfc2253", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_verified", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.tls_client_ciphers_sha1", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_extensions_sha1", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_extensions_sha1_le", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_hello_length", Type::Int)
        .unwrap();
    builder
        .add_field("cf.tls_client_random", Type::Bytes)
        .unwrap();
    builder.add_field("cf.tls_version", Type::Bytes).unwrap();
    builder
        .add_field("cf.web_asset.labels", Type::Array(Type::Bytes.into()))
        .unwrap();
    builder
        .add_field("cf.worker.upstream_zone", Type::Bytes)
        .unwrap();
    builder.add_field("cf.zone.plan", Type::Bytes).unwrap();

    // Http Fields
    builder.add_field("http.cookie", Type::Bytes).unwrap();
    builder.add_field("http.host", Type::Bytes).unwrap();
    builder.add_field("http.referer", Type::Bytes).unwrap();
    builder
        .add_field(
            "http.request.accepted_languages",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.clearance.uuid", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "http.request.cookies",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field("http.request.full_uri", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "http.request.headers",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.headers.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.headers.truncated", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "http.request.headers.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.method", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.timestamp.msec", Type::Int)
        .unwrap();
    builder
        .add_field("http.request.timestamp.sec", Type::Int)
        .unwrap();
    builder.add_field("http.request.uri", Type::Bytes).unwrap();
    builder
        .add_field(
            "http.request.uri.args",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.uri.args.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.uri.args.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.uri.path", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.uri.path.extension", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.uri.query", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.version", Type::Bytes)
        .unwrap();
    builder.add_field("http.user_agent", Type::Bytes).unwrap();
    builder
        .add_field("http.x_forwarded_for", Type::Bytes)
        .unwrap();

    // Ip Fields
    builder.add_field("ip.src", Type::Ip).unwrap();
    builder.add_field("ip.src.asnum", Type::Int).unwrap();
    // Deprecated alias for ip.src.asnum
    builder.add_field("ip.geoip.asnum", Type::Int).unwrap();
    builder.add_field("ip.src.city", Type::Bytes).unwrap();
    builder.add_field("ip.src.continent", Type::Bytes).unwrap();
    // Deprecated alias for ip.src.continent
    builder
        .add_field("ip.geoip.continent", Type::Bytes)
        .unwrap();
    builder.add_field("ip.src.country", Type::Bytes).unwrap();
    // Deprecated alias for ip.src.country
    builder.add_field("ip.geoip.country", Type::Bytes).unwrap();
    builder
        .add_field("ip.src.is_in_european_union", Type::Bool)
        .unwrap();
    // Deprecated alias for ip.src.is_in_european_union
    builder
        .add_field("ip.geoip.is_in_european_union", Type::Bool)
        .unwrap();
    builder.add_field("ip.src.lat", Type::Bytes).unwrap();
    builder.add_field("ip.src.lon", Type::Bytes).unwrap();
    builder.add_field("ip.src.metro_code", Type::Bytes).unwrap();
    builder
        .add_field("ip.src.postal_code", Type::Bytes)
        .unwrap();
    builder.add_field("ip.src.region", Type::Bytes).unwrap();
    builder
        .add_field("ip.src.region_code", Type::Bytes)
        .unwrap();
    builder
        .add_field("ip.src.subdivision_1_iso_code", Type::Bytes)
        .unwrap();
    // Deprecated alias for ip.src.subdivision_1_iso_code
    builder
        .add_field("ip.geoip.subdivision_1_iso_code", Type::Bytes)
        .unwrap();
    builder
        .add_field("ip.src.subdivision_2_iso_code", Type::Bytes)
        .unwrap();
    // Deprecated alias for ip.src.subdivision_2_iso_code
    builder
        .add_field("ip.geoip.subdivision_2_iso_code", Type::Bytes)
        .unwrap();
    builder
        .add_field("ip.src.timezone.name", Type::Bytes)
        .unwrap();

    // Raw Fields
    builder
        .add_field("raw.http.request.full_uri", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "raw.http.request.headers",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "raw.http.request.headers.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "raw.http.request.headers.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("raw.http.request.uri", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "raw.http.request.uri.args",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "raw.http.request.uri.args.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "raw.http.request.uri.args.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("raw.http.request.uri.path", Type::Bytes)
        .unwrap();
    builder
        .add_field("raw.http.request.uri.path.extension", Type::Bytes)
        .unwrap();
    builder
        .add_field("raw.http.request.uri.query", Type::Bytes)
        .unwrap();

    // Ssl Fields
    builder.add_field("ssl", Type::Bool).unwrap();

    // True Fields
    builder.add_field("true", Type::Bool).unwrap();

    // GENERATED_SCHEMA_FIELDS_REQUESTS_EARLY_END
}

/// Request metadata specific to the security products and not available afterwards
fn requests_mid(builder: &mut wirefilter::SchemeBuilder, #[allow(unused)] is_response: bool) {
    // GENERATED_SCHEMA_FIELDS_REQUESTS_MID_START
    // Standard field definitions
    // Cf Fields
    builder
        .add_field("cf.waf.auth_detected", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.has_encrypted_obj", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.has_failed", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.has_malicious_obj", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.has_obj", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.num_malicious_obj", Type::Int)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.num_obj", Type::Int)
        .unwrap();
    builder
        .add_field(
            "cf.waf.content_scan.obj_results",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.waf.content_scan.obj_sizes",
            Type::Array(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.waf.content_scan.obj_types",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.truncated", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.credential_check.password_leaked", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.waf.credential_check.username_and_password_leaked",
            Type::Bool,
        )
        .unwrap();
    builder
        .add_field("cf.waf.credential_check.username_leaked", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.waf.credential_check.username_password_similar",
            Type::Bool,
        )
        .unwrap();
    builder.add_field("cf.waf.score", Type::Int).unwrap();
    builder
        .add_field("cf.waf.score.class", Type::Bytes)
        .unwrap();
    builder.add_field("cf.waf.score.rce", Type::Int).unwrap();
    builder.add_field("cf.waf.score.sqli", Type::Int).unwrap();
    builder.add_field("cf.waf.score.xss", Type::Int).unwrap();
    builder
        .add_field(
            "cf.waf.signature.request.categories",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.waf.signature.request.confidence",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.waf.signature.request.refs",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();

    // Http Fields
    builder
        .add_field(
            "http.request.body.form",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.form.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.form.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.body.mime", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.content_dispositions",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.content_transfer_encodings",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.content_types",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.filenames",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.names",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.body.raw", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.body.size", Type::Int)
        .unwrap();
    builder
        .add_field("http.request.body.truncated", Type::Bool)
        .unwrap();

    // GENERATED_SCHEMA_FIELDS_REQUESTS_MID_END
}

/// Some extended metadata available after the security products, e.g., bot information
fn requests_late(builder: &mut wirefilter::SchemeBuilder, #[allow(unused)] is_response: bool) {
    // GENERATED_SCHEMA_FIELDS_REQUESTS_LATE_START
    // Standard field definitions
    // Cf Fields
    builder
        .add_field("cf.bot_management.corporate_proxy", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.bot_management.detection_ids",
            Type::Array(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field("cf.bot_management.ja3_hash", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.bot_management.ja4", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.bot_management.js_detection.passed", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.bot_management.score", Type::Int)
        .unwrap();
    builder
        .add_field("cf.bot_management.signed_agent", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.bot_management.static_resource", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.bot_management.tags", Type::Array(Type::Bytes.into()))
        .unwrap();
    builder
        .add_field("cf.bot_management.verified_bot", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.intel.ip.attacker_countries",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.intel.ip.attacker_names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.intel.ip.datasets", Type::Array(Type::Bytes.into()))
        .unwrap();
    builder
        .add_field(
            "cf.intel.ip.target_countries",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.intel.ip.target_industries",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.llm.prompt.custom_topic_categories",
            Type::Map(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field("cf.llm.prompt.detected", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.llm.prompt.injection_score", Type::Int)
        .unwrap();
    builder
        .add_field(
            "cf.llm.prompt.pii_categories",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.llm.prompt.pii_detected", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.llm.prompt.token_count", Type::Int)
        .unwrap();
    builder
        .add_field(
            "cf.llm.prompt.unsafe_topic_categories",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.llm.prompt.unsafe_topic_detected", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.verified_bot_category", Type::Bytes)
        .unwrap();

    // GENERATED_SCHEMA_FIELDS_REQUESTS_LATE_END
}

/// Response metadata only available in the response phases
fn response(builder: &mut wirefilter::SchemeBuilder, #[allow(unused)] is_response: bool) {
    // GENERATED_SCHEMA_FIELDS_RESPONSE_START
    // Standard field definitions
    // Cf Fields
    if is_response {
        builder
            .add_field("cf.response.1xxx_code", Type::Int)
            .unwrap();
    }
    if is_response {
        builder
            .add_field("cf.response.error_type", Type::Bytes)
            .unwrap();
    }
    if is_response {
        builder
            .add_field("cf.timings.edge_msec", Type::Int)
            .unwrap();
    }
    if is_response {
        builder
            .add_field("cf.timings.origin_ttfb_msec", Type::Int)
            .unwrap();
    }
    if is_response {
        builder
            .add_field("cf.timings.worker_msec", Type::Int)
            .unwrap();
    }
    // Http Fields
    if is_response {
        builder.add_field("http.response.code", Type::Int).unwrap();
    }
    if is_response {
        builder
            .add_field("http.response.content_type.media_type", Type::Bytes)
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "http.response.headers",
                Type::Map(Type::Array(Type::Bytes.into()).into()),
            )
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "http.response.headers.names",
                Type::Array(Type::Bytes.into()),
            )
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "http.response.headers.values",
                Type::Array(Type::Bytes.into()),
            )
            .unwrap();
    }
    // Raw Fields
    if is_response {
        builder
            .add_field(
                "raw.http.response.headers",
                Type::Map(Type::Array(Type::Bytes.into()).into()),
            )
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "raw.http.response.headers.names",
                Type::Array(Type::Bytes.into()),
            )
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "raw.http.response.headers.values",
                Type::Array(Type::Bytes.into()),
            )
            .unwrap();
    }
    // GENERATED_SCHEMA_FIELDS_RESPONSE_END
}

/// Request metadata that is only available in the custom rules phase
fn phase_custom_rules(builder: &mut wirefilter::SchemeBuilder, #[allow(unused)] is_response: bool) {
    // GENERATED_SCHEMA_FIELDS_PHASE_CUSTOM_RULES_START
    // Standard field definitions
    // Cf Fields
    builder
        .add_field("cf.api_gateway.auth_id_present", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.api_gateway.fallthrough_detected", Type::Bool)
        .unwrap();

    // Http Fields
    builder
        .add_field(
            "http.request.jwt.claims.aud",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.aud.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.aud.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iat.sec",
            Type::Map(Type::Array(Type::Int.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iat.sec.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iat.sec.values",
            Type::Array(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iss",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iss.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iss.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.jti",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.jti.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.jti.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.nbf.sec",
            Type::Map(Type::Array(Type::Int.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.nbf.sec.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.nbf.sec.values",
            Type::Array(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.sub",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.sub.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.sub.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();

    // GENERATED_SCHEMA_FIELDS_PHASE_CUSTOM_RULES_END
}

fn add_all_fields(
    #[allow(unused)] builder: &mut wirefilter::SchemeBuilder,
    #[allow(unused)] is_response: bool,
) {
    // GENERATED_SCHEMA_FIELDS_START
    // Standard field definitions
    // Cf Fields
    builder
        .add_field("cf.api_gateway.auth_id_present", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.api_gateway.fallthrough_detected", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.appsec.request.failed_detections",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.bot_management.corporate_proxy", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.bot_management.detection_ids",
            Type::Array(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field("cf.bot_management.ja3_hash", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.bot_management.ja4", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.bot_management.js_detection.passed", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.bot_management.score", Type::Int)
        .unwrap();
    builder
        .add_field("cf.bot_management.signed_agent", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.bot_management.static_resource", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.bot_management.tags", Type::Array(Type::Bytes.into()))
        .unwrap();
    builder
        .add_field("cf.bot_management.verified_bot", Type::Bool)
        .unwrap();
    builder.add_field("cf.client.bot", Type::Bool).unwrap();
    builder.add_field("cf.edge.client_tcp", Type::Bool).unwrap();
    builder
        .add_field("cf.edge.l4.delivery_rate", Type::Int)
        .unwrap();
    builder.add_field("cf.edge.server_ip", Type::Ip).unwrap();
    builder.add_field("cf.edge.server_port", Type::Int).unwrap();
    builder
        .add_field("cf.hostname.metadata", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "cf.intel.ip.attacker_countries",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.intel.ip.attacker_names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.intel.ip.datasets", Type::Array(Type::Bytes.into()))
        .unwrap();
    builder
        .add_field(
            "cf.intel.ip.target_countries",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.intel.ip.target_industries",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.llm.prompt.custom_topic_categories",
            Type::Map(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field("cf.llm.prompt.detected", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.llm.prompt.injection_score", Type::Int)
        .unwrap();
    builder
        .add_field(
            "cf.llm.prompt.pii_categories",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.llm.prompt.pii_detected", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.llm.prompt.token_count", Type::Int)
        .unwrap();
    builder
        .add_field(
            "cf.llm.prompt.unsafe_topic_categories",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.llm.prompt.unsafe_topic_detected", Type::Bool)
        .unwrap();
    builder.add_field("cf.random_seed", Type::Bytes).unwrap();
    builder.add_field("cf.ray_id", Type::Bytes).unwrap();
    if is_response {
        builder
            .add_field("cf.response.1xxx_code", Type::Int)
            .unwrap();
    }
    if is_response {
        builder
            .add_field("cf.response.error_type", Type::Bytes)
            .unwrap();
    }
    builder
        .add_field(
            "cf.schema_validation.learned.body.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.cookies.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.headers.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.path.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.query.undeclared_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.learned.query.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.schema_validation.learned.violated", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.body.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.cookies.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.headers.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.path.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.query.undeclared_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.schema_validation.uploaded.query.violated_parameters",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.schema_validation.uploaded.violated", Type::Bool)
        .unwrap();
    builder.add_field("cf.threat_score", Type::Int).unwrap();
    builder
        .add_field("cf.timings.client_quic_rtt_msec", Type::Int)
        .unwrap();
    builder
        .add_field("cf.timings.client_tcp_rtt_msec", Type::Int)
        .unwrap();
    if is_response {
        builder
            .add_field("cf.timings.edge_msec", Type::Int)
            .unwrap();
    }
    if is_response {
        builder
            .add_field("cf.timings.origin_ttfb_msec", Type::Int)
            .unwrap();
    }
    if is_response {
        builder
            .add_field("cf.timings.worker_msec", Type::Int)
            .unwrap();
    }
    builder.add_field("cf.tls_cipher", Type::Bytes).unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_chain_rfc9440", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "cf.tls_client_auth.cert_chain_rfc9440_too_large",
            Type::Bool,
        )
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_fingerprint_sha1", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_fingerprint_sha256", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_dn", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_dn_legacy", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_dn_rfc2253", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_serial", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_issuer_ski", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_not_after", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_not_before", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_presented", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_revoked", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_rfc9440", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_rfc9440_too_large", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_serial", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_ski", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_subject_dn", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_subject_dn_legacy", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_subject_dn_rfc2253", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_auth.cert_verified", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.tls_client_ciphers_sha1", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_extensions_sha1", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_extensions_sha1_le", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.tls_client_hello_length", Type::Int)
        .unwrap();
    builder
        .add_field("cf.tls_client_random", Type::Bytes)
        .unwrap();
    builder.add_field("cf.tls_version", Type::Bytes).unwrap();
    builder
        .add_field("cf.verified_bot_category", Type::Bytes)
        .unwrap();
    builder
        .add_field("cf.waf.auth_detected", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.has_encrypted_obj", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.has_failed", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.has_malicious_obj", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.has_obj", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.num_malicious_obj", Type::Int)
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.num_obj", Type::Int)
        .unwrap();
    builder
        .add_field(
            "cf.waf.content_scan.obj_results",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.waf.content_scan.obj_sizes",
            Type::Array(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.waf.content_scan.obj_types",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.waf.content_scan.truncated", Type::Bool)
        .unwrap();
    builder
        .add_field("cf.waf.credential_check.password_leaked", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.waf.credential_check.username_and_password_leaked",
            Type::Bool,
        )
        .unwrap();
    builder
        .add_field("cf.waf.credential_check.username_leaked", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "cf.waf.credential_check.username_password_similar",
            Type::Bool,
        )
        .unwrap();
    builder.add_field("cf.waf.score", Type::Int).unwrap();
    builder
        .add_field("cf.waf.score.class", Type::Bytes)
        .unwrap();
    builder.add_field("cf.waf.score.rce", Type::Int).unwrap();
    builder.add_field("cf.waf.score.sqli", Type::Int).unwrap();
    builder.add_field("cf.waf.score.xss", Type::Int).unwrap();
    builder
        .add_field(
            "cf.waf.signature.request.categories",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.waf.signature.request.confidence",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "cf.waf.signature.request.refs",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("cf.web_asset.labels", Type::Array(Type::Bytes.into()))
        .unwrap();
    builder
        .add_field("cf.worker.upstream_zone", Type::Bytes)
        .unwrap();
    builder.add_field("cf.zone.plan", Type::Bytes).unwrap();

    // Http Fields
    builder.add_field("http.cookie", Type::Bytes).unwrap();
    builder.add_field("http.host", Type::Bytes).unwrap();
    builder.add_field("http.referer", Type::Bytes).unwrap();
    builder
        .add_field(
            "http.request.accepted_languages",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.form",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.form.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.form.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.body.mime", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.content_dispositions",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.content_transfer_encodings",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.content_types",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.filenames",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.names",
            Type::Array(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.body.multipart.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.body.raw", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.body.size", Type::Int)
        .unwrap();
    builder
        .add_field("http.request.body.truncated", Type::Bool)
        .unwrap();
    builder
        .add_field("http.request.clearance.uuid", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "http.request.cookies",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field("http.request.full_uri", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "http.request.headers",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.headers.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.headers.truncated", Type::Bool)
        .unwrap();
    builder
        .add_field(
            "http.request.headers.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.aud",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.aud.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.aud.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iat.sec",
            Type::Map(Type::Array(Type::Int.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iat.sec.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iat.sec.values",
            Type::Array(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iss",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iss.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.iss.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.jti",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.jti.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.jti.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.nbf.sec",
            Type::Map(Type::Array(Type::Int.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.nbf.sec.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.nbf.sec.values",
            Type::Array(Type::Int.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.sub",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.sub.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.jwt.claims.sub.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.method", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.timestamp.msec", Type::Int)
        .unwrap();
    builder
        .add_field("http.request.timestamp.sec", Type::Int)
        .unwrap();
    builder.add_field("http.request.uri", Type::Bytes).unwrap();
    builder
        .add_field(
            "http.request.uri.args",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.uri.args.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "http.request.uri.args.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("http.request.uri.path", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.uri.path.extension", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.uri.query", Type::Bytes)
        .unwrap();
    builder
        .add_field("http.request.version", Type::Bytes)
        .unwrap();
    if is_response {
        builder.add_field("http.response.code", Type::Int).unwrap();
    }
    if is_response {
        builder
            .add_field("http.response.content_type.media_type", Type::Bytes)
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "http.response.headers",
                Type::Map(Type::Array(Type::Bytes.into()).into()),
            )
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "http.response.headers.names",
                Type::Array(Type::Bytes.into()),
            )
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "http.response.headers.values",
                Type::Array(Type::Bytes.into()),
            )
            .unwrap();
    }
    builder.add_field("http.user_agent", Type::Bytes).unwrap();
    builder
        .add_field("http.x_forwarded_for", Type::Bytes)
        .unwrap();

    // Ip Fields
    builder.add_field("ip.src", Type::Ip).unwrap();
    builder.add_field("ip.src.asnum", Type::Int).unwrap();
    // Deprecated alias for ip.src.asnum
    builder.add_field("ip.geoip.asnum", Type::Int).unwrap();
    builder.add_field("ip.src.city", Type::Bytes).unwrap();
    builder.add_field("ip.src.continent", Type::Bytes).unwrap();
    // Deprecated alias for ip.src.continent
    builder
        .add_field("ip.geoip.continent", Type::Bytes)
        .unwrap();
    builder.add_field("ip.src.country", Type::Bytes).unwrap();
    // Deprecated alias for ip.src.country
    builder.add_field("ip.geoip.country", Type::Bytes).unwrap();
    builder
        .add_field("ip.src.is_in_european_union", Type::Bool)
        .unwrap();
    // Deprecated alias for ip.src.is_in_european_union
    builder
        .add_field("ip.geoip.is_in_european_union", Type::Bool)
        .unwrap();
    builder.add_field("ip.src.lat", Type::Bytes).unwrap();
    builder.add_field("ip.src.lon", Type::Bytes).unwrap();
    builder.add_field("ip.src.metro_code", Type::Bytes).unwrap();
    builder
        .add_field("ip.src.postal_code", Type::Bytes)
        .unwrap();
    builder.add_field("ip.src.region", Type::Bytes).unwrap();
    builder
        .add_field("ip.src.region_code", Type::Bytes)
        .unwrap();
    builder
        .add_field("ip.src.subdivision_1_iso_code", Type::Bytes)
        .unwrap();
    // Deprecated alias for ip.src.subdivision_1_iso_code
    builder
        .add_field("ip.geoip.subdivision_1_iso_code", Type::Bytes)
        .unwrap();
    builder
        .add_field("ip.src.subdivision_2_iso_code", Type::Bytes)
        .unwrap();
    // Deprecated alias for ip.src.subdivision_2_iso_code
    builder
        .add_field("ip.geoip.subdivision_2_iso_code", Type::Bytes)
        .unwrap();
    builder
        .add_field("ip.src.timezone.name", Type::Bytes)
        .unwrap();

    // Raw Fields
    builder
        .add_field("raw.http.request.full_uri", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "raw.http.request.headers",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "raw.http.request.headers.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "raw.http.request.headers.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("raw.http.request.uri", Type::Bytes)
        .unwrap();
    builder
        .add_field(
            "raw.http.request.uri.args",
            Type::Map(Type::Array(Type::Bytes.into()).into()),
        )
        .unwrap();
    builder
        .add_field(
            "raw.http.request.uri.args.names",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field(
            "raw.http.request.uri.args.values",
            Type::Array(Type::Bytes.into()),
        )
        .unwrap();
    builder
        .add_field("raw.http.request.uri.path", Type::Bytes)
        .unwrap();
    builder
        .add_field("raw.http.request.uri.path.extension", Type::Bytes)
        .unwrap();
    builder
        .add_field("raw.http.request.uri.query", Type::Bytes)
        .unwrap();
    if is_response {
        builder
            .add_field(
                "raw.http.response.headers",
                Type::Map(Type::Array(Type::Bytes.into()).into()),
            )
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "raw.http.response.headers.names",
                Type::Array(Type::Bytes.into()),
            )
            .unwrap();
    }
    if is_response {
        builder
            .add_field(
                "raw.http.response.headers.values",
                Type::Array(Type::Bytes.into()),
            )
            .unwrap();
    }
    // Ssl Fields
    builder.add_field("ssl", Type::Bool).unwrap();

    // True Fields
    builder.add_field("true", Type::Bool).unwrap();

    // GENERATED_SCHEMA_FIELDS_END
}

/// Per-phase scheme mapping. Currently each phase uses the same base scheme,
/// but this allows switching to phase-specific schemes later without API churn.
pub static SCHEMES: LazyLock<HashMap<Phase, Scheme>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    for p in Phase::iter() {
        m.insert(p, build_scheme(p));
    }
    m
});
