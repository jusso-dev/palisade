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
    // Entries are kept through their last valid second, then purged.
    assert!(!cache.check_and_insert("_a1", NOW + 300, NOW + 300));
    assert!(cache.check_and_insert("_a1", NOW + 2000, NOW + 301));
}

#[test]
fn replay_entry_outlives_every_instant_the_assertion_still_validates() {
    // IssueInstant up to the allowed skew ahead of the server clock, and a
    // long bearer window: the assertion stays acceptable until IssueInstant
    // plus the maximum age plus skew. The entry must be present for every
    // one of those seconds.
    let idp = TestIdp::new();
    let issued = NOW + CLOCK_SKEW_SECS;
    let a = assertion("_ra", issued, None, "ada@example.test", &[]).replace(
        &jiff::Timestamp::from_second(issued + 300)
            .unwrap()
            .to_string(),
        &jiff::Timestamp::from_second(issued + 3600)
            .unwrap()
            .to_string(),
    );
    let xml = response(&idp.sign(&a, "_ra"), issued, None);
    let mut t = trust(&idp);
    t.allow_idp_initiated = true;
    let first = validate_response(&t, &b64(&xml), None, None, NOW).unwrap();
    assert_eq!(
        first.replay_until,
        issued + MAX_ASSERTION_AGE_SECS + CLOCK_SKEW_SECS
    );
    let cache = ReplayCache::default();
    assert!(cache.check_and_insert("_ra", first.replay_until, NOW));
    let mut last_valid = None;
    for now in NOW..=NOW + 3 * 3600 {
        if validate_response(&t, &b64(&xml), None, None, now).is_ok() {
            last_valid = Some(now);
            // Touch the cache at this time (purges anything expired).
            assert!(
                !cache.check_and_insert("_ra", first.replay_until, now),
                "replayed at {now}"
            );
            assert!(cache.contains("_ra"), "entry purged at {now}");
        }
    }
    assert_eq!(last_valid, Some(first.replay_until));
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

    // Tampered ciphertext fails GCM authentication. Only the content
    // (EncryptedData) CipherValue changes; the RSA-wrapped key is left
    // intact, so OAEP succeeds and the failure must come from the tag check.
    let marker = "</xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>";
    let start = xml.find(marker).unwrap() + marker.len();
    let end = start + xml[start..].find("</xenc:CipherValue>").unwrap();
    let mut blob = B64.decode(&xml[start..end]).unwrap();
    let last = blob.len() - 1; // inside the 16-byte authentication tag
    blob[last] ^= 0x01;
    let bad = format!("{}{}{}", &xml[..start], B64.encode(&blob), &xml[end..]);
    let e = validate_response(&t, &b64(&bad), Some("_r"), Some(&loaded), NOW).unwrap_err();
    assert!(e.0.contains("failed authentication"), "{e}");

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

#[test]
fn expired_certificate_in_rollover_does_not_block_the_valid_one() {
    // An old certificate that has since expired (valid 2000..2010) sits
    // next to the current one, as after a rollover.
    let idp = TestIdp::new();
    let old = TestIdp::with_validity(b"000101000000Z", b"100101000000Z");
    let certs = vec![old.cert_b64.clone(), idp.cert_b64.clone()];
    // Strict save-time validation still flags the expired certificate...
    assert!(idp_keys(&certs, NOW).is_err());
    // ...but at sign-in only the usable key is kept, and verification works.
    let keys = active_idp_keys(&certs, NOW).unwrap();
    assert_eq!(keys.len(), 1);
    let mut t = trust(&idp);
    t.idp_keys = keys;
    let xml = signed_response(&idp, Some("_r"));
    assert!(validate_response(&t, &b64(&xml), Some("_r"), None, NOW).is_ok());
    // With no currently valid certificate, sign-in fails closed.
    assert!(active_idp_keys(std::slice::from_ref(&old.cert_b64), NOW).is_err());
    // Malformed certificates are still errors.
    assert!(active_idp_keys(&["not base64!".to_owned(), idp.cert_b64.clone()], NOW).is_err());
}

#[test]
fn test_signer_handles_targets_without_a_direct_issuer() {
    // A target with no Issuer of its own, whose descendant has one: the
    // signature must go at the start of the target, not into the child.
    let idp = TestIdp::new();
    let doc = format!(
        "<saml:Assertion xmlns:saml=\"{SAML_NS}\" ID=\"_t\"><saml:Advice><saml:Assertion ID=\"_inner\"><saml:Issuer>x</saml:Issuer></saml:Assertion></saml:Advice></saml:Assertion>"
    );
    let signed = idp.sign(&doc, "_t");
    let parsed = xml::parse(signed.as_bytes()).unwrap();
    let root = parsed.root();
    let first = parsed.child_elements(root).next().unwrap();
    assert!(parsed.is(first, DSIG_NS, "Signature"), "{signed}");
    // And a leaf target with no Issuer at all no longer panics.
    let leaf = format!("<saml:Assertion xmlns:saml=\"{SAML_NS}\" ID=\"_l\"/>");
    let signed = idp.sign(&leaf, "_l");
    assert!(signed.contains("<ds:Signature"));
    assert!(xml::parse(signed.as_bytes()).is_ok());
}
