//! SAML SP tests, including an XML-signature-wrapping (XSW), comment
//! injection, unsigned/tampered assertion and replay attack corpus (#204).

use super::test_support::{
    ACS, B64, IDP_ENTITY, SP_ENTITY, TestIdp, assertion, encrypt, response, sp_rsa_key,
};
use super::*;

const NOW: i64 = 1_780_000_000;

fn trust(idp: &TestIdp) -> SamlTrust {
    SamlTrust {
        sp_entity_id: SP_ENTITY.to_owned(),
        acs_url: ACS.to_owned(),
        idp_entity_id: IDP_ENTITY.to_owned(),
        idp_keys: idp_keys(std::slice::from_ref(&idp.cert_b64), NOW).unwrap(),
        allow_idp_initiated: false,
        require_encrypted: false,
    }
}

fn b64(s: &str) -> String {
    B64.encode(s.as_bytes())
}

fn signed_response(idp: &TestIdp, req: Option<&str>) -> String {
    let a = idp.sign(
        &assertion("_a1", NOW, req, "ada@example.test", &["admins", "ops"]),
        "_a1",
    );
    response(&a, NOW, req)
}

#[test]
fn accepts_a_valid_signed_assertion() {
    let idp = TestIdp::new();
    let xml = signed_response(&idp, Some("_req1"));
    let got = validate_response(&trust(&idp), &b64(&xml), Some("_req1"), None, NOW).unwrap();
    assert_eq!(got.name_id, "ada@example.test");
    assert_eq!(got.assertion_id, "_a1");
    assert_eq!(got.attributes["groups"], vec!["admins", "ops"]);
    assert!(!got.was_encrypted);
    assert_eq!(got.not_on_or_after, NOW + 300);
}

#[test]
fn interop_fixture_signed_by_an_independent_implementation_verifies() {
    // Signed with RSA-SHA256 over libxml2's exclusive C14N (with an
    // InclusiveNamespaces prefix list) by an independent toolchain; only the
    // public certificate is committed.
    let xml = include_str!("../testdata/saml-interop-response.xml");
    let cert = include_str!("../testdata/saml-interop-idp-cert.pem.txt");
    let now = parse_instant("2026-06-01T10:00:00Z").unwrap();
    let t = SamlTrust {
        sp_entity_id: SP_ENTITY.to_owned(),
        acs_url: ACS.to_owned(),
        idp_entity_id: IDP_ENTITY.to_owned(),
        idp_keys: idp_keys(&[cert.to_owned()], now).unwrap(),
        allow_idp_initiated: false,
        require_encrypted: false,
    };
    let got = validate_response(&t, &b64(xml), Some("_req123"), None, now).unwrap();
    assert_eq!(got.name_id, "ada@example.test");
    assert_eq!(got.attributes["displayName"], vec!["Ada & \"Co\" <Ops>"]);
    assert_eq!(
        got.attributes["groups"],
        vec!["palisade-admins", "helpdesk"]
    );

    // One changed byte in a signed attribute breaks it.
    let tampered = xml.replace("helpdesk", "helpdesl");
    let e = validate_response(&t, &b64(&tampered), Some("_req123"), None, now).unwrap_err();
    assert!(e.0.contains("digest mismatch"), "{e}");
}

#[test]
fn rejects_tampered_signed_values() {
    let idp = TestIdp::new();
    let xml = signed_response(&idp, Some("_req1")).replacen(
        "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test",
        "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">eve@example.test",
        1,
    );
    let e = validate_response(&trust(&idp), &b64(&xml), Some("_req1"), None, NOW).unwrap_err();
    assert!(e.0.contains("digest mismatch"), "{e}");
}

#[test]
fn rejects_unsigned_assertions_even_inside_a_signed_looking_response() {
    let idp = TestIdp::new();
    let xml = response(
        &assertion("_a1", NOW, Some("_r"), "ada@example.test", &[]),
        NOW,
        Some("_r"),
    );
    let e = validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).unwrap_err();
    assert!(e.0.contains("Assertion signature"), "{e}");
}

#[test]
fn rejects_signatures_from_other_keys() {
    let idp = TestIdp::new();
    let other = TestIdp::new();
    let xml = signed_response(&other, Some("_r"));
    let e = validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).unwrap_err();
    assert!(e.0.contains("does not verify"), "{e}");
}

#[test]
fn xsw_evil_assertion_beside_the_signed_one_is_rejected() {
    let idp = TestIdp::new();
    let good = idp.sign(
        &assertion("_a1", NOW, Some("_r"), "ada@example.test", &[]),
        "_a1",
    );
    let evil = assertion("_evil", NOW, Some("_r"), "eve@example.test", &["admins"]);
    for inner in [format!("{evil}{good}"), format!("{good}{evil}")] {
        let xml = response(&inner, NOW, Some("_r"));
        let e = validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).unwrap_err();
        assert!(e.0.contains("exactly one assertion"), "{e}");
    }
}

#[test]
fn xsw_signed_assertion_wrapped_inside_an_evil_one_is_rejected() {
    let idp = TestIdp::new();
    let good = idp.sign(
        &assertion("_a1", NOW, Some("_r"), "ada@example.test", &[]),
        "_a1",
    );
    // XSW #3/#4: the signed original is hidden inside the evil assertion
    // (e.g. in an Advice or Extensions element).
    let evil = assertion("_evil", NOW, Some("_r"), "eve@example.test", &["admins"]).replacen(
        "<saml:Subject>",
        &format!("<saml:Advice>{good}</saml:Advice><saml:Subject>"),
        1,
    );
    let xml = response(&evil, NOW, Some("_r"));
    let e = validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).unwrap_err();
    assert!(e.0.contains("exactly one assertion"), "{e}");
}

#[test]
fn xsw_copied_signature_on_an_evil_assertion_is_rejected() {
    let idp = TestIdp::new();
    let good = idp.sign(
        &assertion("_a1", NOW, Some("_r"), "ada@example.test", &[]),
        "_a1",
    );
    // Move the valid signature (which references #_a1) onto an evil
    // assertion with a different ID.
    let sig_start = good.find("<ds:Signature").unwrap();
    let sig_end = good.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let sig = &good[sig_start..sig_end];
    let evil = assertion("_evil", NOW, Some("_r"), "eve@example.test", &["admins"]).replacen(
        "</saml:Issuer>",
        &format!("</saml:Issuer>{sig}"),
        1,
    );
    let xml = response(&evil, NOW, Some("_r"));
    let e = validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).unwrap_err();
    assert!(e.0.contains("does not cover the signed element"), "{e}");

    // Same again with the evil assertion reusing the signed ID, and the
    // original stashed in the Response: duplicate IDs are refused.
    let evil_same_id = evil.replacen("ID=\"_evil\"", "ID=\"_a1\"", 1);
    let xml = response(
        &format!("{evil_same_id}<samlp:Extensions>{good}</samlp:Extensions>"),
        NOW,
        Some("_r"),
    );
    let e = validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).unwrap_err();
    assert!(
        e.0.contains("duplicate ID") || e.0.contains("exactly one assertion"),
        "{e}"
    );
}

#[test]
fn comment_injection_cannot_truncate_signed_values() {
    let idp = TestIdp::new();
    let signed = idp.sign(
        &assertion("_a1", NOW, Some("_r"), "admin@example.test.evil.test", &[]),
        "_a1",
    );
    // A comment inserted after signing still verifies (C14N without
    // comments), so the value read must be the full signed value.
    let injected = signed.replacen(
        "admin@example.test.evil.test</saml:NameID>",
        "admin@example.test<!---->.evil.test</saml:NameID>",
        1,
    );
    let xml = response(&injected, NOW, Some("_r"));
    let got = validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).unwrap();
    assert_eq!(got.name_id, "admin@example.test.evil.test");
}

#[test]
fn rejects_dtds_and_entity_expansion() {
    let idp = TestIdp::new();
    let xml = format!(
        "<!DOCTYPE r [<!ENTITY a \"aaaaaaaa\">]>{}",
        signed_response(&idp, Some("_r"))
    );
    assert!(validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).is_err());
}

#[test]
fn idp_initiated_is_off_by_default_and_request_binding_is_enforced() {
    let idp = TestIdp::new();
    let unsolicited = signed_response(&idp, None);
    let e = validate_response(&trust(&idp), &b64(&unsolicited), None, None, NOW).unwrap_err();
    assert!(e.0.contains("IdP-initiated"), "{e}");

    let mut t = trust(&idp);
    t.allow_idp_initiated = true;
    assert!(validate_response(&t, &b64(&unsolicited), None, None, NOW).is_ok());

    // A response to some other (or already consumed) request is refused.
    let solicited = signed_response(&idp, Some("_req1"));
    assert!(validate_response(&t, &b64(&solicited), None, None, NOW).is_err());
    assert!(validate_response(&t, &b64(&solicited), Some("_req2"), None, NOW).is_err());
}

#[test]
fn enforces_audience_recipient_issuer_and_time_windows() {
    let idp = TestIdp::new();
    let xml = signed_response(&idp, Some("_r"));
    let b = b64(&xml);

    let mut t = trust(&idp);
    t.sp_entity_id = "https://other-sp.example.test".to_owned();
    assert!(
        validate_response(&t, &b, Some("_r"), None, NOW)
            .unwrap_err()
            .0
            .contains("not addressed")
    );

    let mut t = trust(&idp);
    t.acs_url = "https://other.example.test/acs".to_owned();
    assert!(validate_response(&t, &b, Some("_r"), None, NOW).is_err());

    let mut t = trust(&idp);
    t.idp_entity_id = "https://other-idp.example.test".to_owned();
    assert!(validate_response(&t, &b, Some("_r"), None, NOW).is_err());

    let t = trust(&idp);
    // Expired (past NotOnOrAfter plus skew).
    assert!(validate_response(&t, &b, Some("_r"), None, NOW + 400).is_err());
    // Issued in the future beyond skew.
    assert!(validate_response(&t, &b, Some("_r"), None, NOW - 120).is_err());
    // Within skew is fine.
    assert!(validate_response(&t, &b, Some("_r"), None, NOW - 30).is_ok());
}

#[test]
fn replay_cache_rejects_reused_assertion_ids() {
    let cache = ReplayCache::default();
    assert!(cache.check_and_insert("_a1", NOW + 300, NOW));
    assert!(!cache.check_and_insert("_a1", NOW + 300, NOW + 10));
    // Expired entries are purged.
    assert!(cache.check_and_insert("_a1", NOW + 2000, NOW + 2000));
}

#[test]
fn encrypted_assertions_decrypt_and_cbc_or_unencrypted_is_refused_when_required() {
    let idp = TestIdp::new();
    let (sp_key, sp_der) = sp_rsa_key();
    let loaded = load_sp_private_key(&sp_der).unwrap();
    let signed = idp.sign(
        &assertion("_a1", NOW, Some("_r"), "ada@example.test", &["ops"]),
        "_a1",
    );

    let enc = encrypt(&signed, &sp_key, false);
    let xml = response(&enc, NOW, Some("_r"));
    let mut t = trust(&idp);
    t.require_encrypted = true;
    let got = validate_response(&t, &b64(&xml), Some("_r"), Some(&loaded), NOW).unwrap();
    assert!(got.was_encrypted);
    assert_eq!(got.attributes["groups"], vec!["ops"]);

    // Without a key, decryption is impossible.
    assert!(validate_response(&t, &b64(&xml), Some("_r"), None, NOW).is_err());

    // AES-CBC content encryption is refused (padding oracle risk).
    let cbc = response(&encrypt(&signed, &sp_key, true), NOW, Some("_r"));
    let e = validate_response(&t, &b64(&cbc), Some("_r"), Some(&loaded), NOW).unwrap_err();
    assert!(e.0.contains("AES-GCM"), "{e}");

    // A plain assertion is refused when encryption is required.
    let plain = response(&signed, NOW, Some("_r"));
    assert!(validate_response(&t, &b64(&plain), Some("_r"), Some(&loaded), NOW).is_err());

    // Tampered ciphertext fails GCM authentication.
    let bad = xml.replacen(
        "<xenc:CipherData><xenc:CipherValue>",
        "<xenc:CipherData><xenc:CipherValue>AAAA",
        2,
    );
    assert!(validate_response(&t, &b64(&bad), Some("_r"), Some(&loaded), NOW).is_err());

    // An unsigned assertion inside a valid encryption envelope is refused.
    let unsigned = response(
        &encrypt(
            &assertion("_a2", NOW, Some("_r"), "eve@example.test", &[]),
            &sp_key,
            false,
        ),
        NOW,
        Some("_r"),
    );
    assert!(validate_response(&t, &b64(&unsigned), Some("_r"), Some(&loaded), NOW).is_err());
}

#[test]
fn weak_algorithms_are_refused() {
    let idp = TestIdp::new();
    let xml = signed_response(&idp, Some("_r")).replacen(
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        1,
    );
    let e = validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).unwrap_err();
    assert!(e.0.contains("not allowed"), "{e}");
}

#[test]
fn unsuccessful_status_is_refused() {
    let idp = TestIdp::new();
    let xml = signed_response(&idp, Some("_r")).replacen("status:Success", "status:Requester", 1);
    assert!(validate_response(&trust(&idp), &b64(&xml), Some("_r"), None, NOW).is_err());
}

#[test]
fn metadata_import_and_export_round_trip() {
    let idp = TestIdp::new();
    let md = format!(
        "<md:EntityDescriptor xmlns:md=\"{MD_NS}\" xmlns:ds=\"{DSIG_NS}\" entityID=\"{IDP_ENTITY}\"><md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>\n{}\n</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding=\"{BINDING_REDIRECT}\" Location=\"https://idp.example.test/slo\"/><md:SingleSignOnService Binding=\"{BINDING_POST}\" Location=\"https://idp.example.test/post\"/><md:SingleSignOnService Binding=\"{BINDING_REDIRECT}\" Location=\"https://idp.example.test/sso\"/></md:IDPSSODescriptor></md:EntityDescriptor>",
        idp.cert_b64
    );
    let parsed = parse_idp_metadata(md.as_bytes()).unwrap();
    assert_eq!(parsed.entity_id, IDP_ENTITY);
    assert_eq!(parsed.sso_url, "https://idp.example.test/sso");
    assert_eq!(
        parsed.slo_url.as_deref(),
        Some("https://idp.example.test/slo")
    );
    assert_eq!(parsed.signing_certs, vec![idp.cert_b64.clone()]);

    let sp = sp_metadata(SP_ENTITY, ACS, None);
    assert!(sp.contains("WantAssertionsSigned=\"true\""));
    assert!(xml::parse(sp.as_bytes()).is_ok());
}

#[test]
fn authn_request_redirect_is_deflated_and_bound_to_the_request_id() {
    let url = authn_request_redirect(
        "https://idp.example.test/sso?tenant=a",
        SP_ENTITY,
        ACS,
        "_req9",
        "2026-06-01T10:00:00Z",
        "state-1",
        true,
    );
    assert!(url.starts_with("https://idp.example.test/sso?tenant=a&SAMLRequest="));
    let q = url.split_once('?').unwrap().1;
    let pairs: std::collections::BTreeMap<String, String> =
        form_urlencoded::parse(q.as_bytes()).into_owned().collect();
    assert_eq!(pairs["RelayState"], "state-1");
    let raw = B64.decode(pairs["SAMLRequest"].as_bytes()).unwrap();
    let inflated = miniz_oxide::inflate::decompress_to_vec(&raw).unwrap();
    let doc = xml::parse(&inflated).unwrap();
    assert_eq!(doc.attr(0, "ID"), Some("_req9"));
    assert_eq!(doc.attr(0, "ForceAuthn"), Some("true"));
    assert_eq!(doc.attr(0, "AssertionConsumerServiceURL"), Some(ACS));
}

#[test]
fn certificates_outside_validity_are_refused() {
    let idp = TestIdp::new();
    // The test certificate is valid 2020..2049.
    assert!(idp_keys(std::slice::from_ref(&idp.cert_b64), 1_000_000_000).is_err());
    assert!(idp_keys(&[], NOW).is_err());
    assert!(idp_keys(&["not base64!".to_owned()], NOW).is_err());
}
