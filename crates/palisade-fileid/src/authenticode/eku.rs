//! Extended key usage (EKU) catalogue (#49).

#![forbid(unsafe_code)]

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

use super::asn1::ObjectId;

/// Known EKU: DER OID content octets, dotted form, and friendly name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KnownEku {
    /// OID as DER content octets.
    pub oid: &'static [u8],
    /// Dotted-decimal form.
    pub dotted: &'static str,
    /// Friendly name.
    pub name: &'static str,
}

impl KnownEku {
    /// Returns the OID.
    #[must_use]
    pub fn id(&self) -> ObjectId {
        ObjectId::from_der(self.oid)
    }
}

macro_rules! define_ekus {
    ($($(#[$doc:meta])* $ident:ident => ($oid:expr, $dotted:literal, $name:literal);)*) => {
        $(
            $(#[$doc])*
            pub const $ident: KnownEku = KnownEku { oid: $oid, dotted: $dotted, name: $name };
        )*
        /// Every known EKU.
        pub const CATALOGUE: [KnownEku; 18] = [$($ident),*];
    };
}

define_ekus! {
    /// 2.5.29.37.0 `anyExtendedKeyUsage`.
    ANY => (&[0x55, 0x1d, 0x25, 0x00], "2.5.29.37.0", "Any Purpose");
    /// 1.3.6.1.5.5.7.3.1 TLS server authentication.
    SERVER_AUTH => (&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01], "1.3.6.1.5.5.7.3.1", "Server Authentication");
    /// 1.3.6.1.5.5.7.3.2 TLS client authentication.
    CLIENT_AUTH => (&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02], "1.3.6.1.5.5.7.3.2", "Client Authentication");
    /// 1.3.6.1.5.5.7.3.3 code signing.
    CODE_SIGNING => (&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03], "1.3.6.1.5.5.7.3.3", "Code Signing");
    /// 1.3.6.1.5.5.7.3.4 email protection.
    EMAIL_PROTECTION => (&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04], "1.3.6.1.5.5.7.3.4", "Secure Email");
    /// 1.3.6.1.5.5.7.3.8 time stamping.
    TIME_STAMPING => (&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08], "1.3.6.1.5.5.7.3.8", "Time Stamping");
    /// 1.3.6.1.5.5.7.3.9 OCSP signing.
    OCSP_SIGNING => (&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09], "1.3.6.1.5.5.7.3.9", "OCSP Signing");
    /// 1.3.6.1.5.5.7.3.36 document signing (RFC 9336).
    DOCUMENT_SIGNING => (&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24], "1.3.6.1.5.5.7.3.36", "Document Signing");
    /// 1.3.6.1.4.1.311.10.3.5 hardware driver certification EKU.
    HARDWARE_CERTIFICATION => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x05], "1.3.6.1.4.1.311.10.3.5", "Hardware Driver Certification");
    /// 1.3.6.1.4.1.311.10.3.6 OS component verification.
    OS_COMPONENT => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x06], "1.3.6.1.4.1.311.10.3.6", "OS Component Verification");
    /// 1.3.6.1.4.1.311.10.3.12 legacy document signing.
    DOCUMENT_SIGNING_LEGACY => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x0c], "1.3.6.1.4.1.311.10.3.12", "Document Signing (legacy)");
    /// 1.3.6.1.4.1.311.10.3.13 lifetime signing (#50).
    LIFETIME_SIGNING => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x0d], "1.3.6.1.4.1.311.10.3.13", "Lifetime Signing");
    /// 1.3.6.1.4.1.311.10.3.22 Protected Process Light verification.
    PROTECTED_PROCESS_LIGHT => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x16], "1.3.6.1.4.1.311.10.3.22", "Protected Process Light Verification");
    /// 1.3.6.1.4.1.311.10.3.24 Protected Process verification.
    PROTECTED_PROCESS => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x18], "1.3.6.1.4.1.311.10.3.24", "Protected Process Verification");
    /// 1.3.6.1.4.1.311.61.1.1 kernel-mode code signing.
    KERNEL_MODE_CODE_SIGNING => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x3d, 0x01, 0x01], "1.3.6.1.4.1.311.61.1.1", "Kernel Mode Code Signing");
    /// 1.3.6.1.4.1.311.61.4.1 Early Launch Antimalware drivers.
    EARLY_LAUNCH_ANTIMALWARE => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x3d, 0x04, 0x01], "1.3.6.1.4.1.311.61.4.1", "Early Launch Antimalware Driver");
    /// 1.3.6.1.4.1.311.61.5.1 HAL extension.
    HAL_EXTENSION => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x3d, 0x05, 0x01], "1.3.6.1.4.1.311.61.5.1", "HAL Extension");
    /// 1.3.6.1.4.1.311.76.3.1 package store signing.
    STORE_SIGNING => (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x4c, 0x03, 0x01], "1.3.6.1.4.1.311.76.3.1", "Package Store Signing");
}

/// Catalogue entry for `oid`, if it is a known EKU.
#[must_use]
pub fn lookup(oid: &ObjectId) -> Option<&'static KnownEku> {
    CATALOGUE.iter().find(|k| k.oid == oid.as_bytes())
}

/// One EKU of a certificate, serialized as `{"oid", "name", "os_policy_value"}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Eku {
    /// OID, known or unknown.
    pub oid: ObjectId,
    /// Friendly name for a known EKU.
    pub name: Option<&'static str>,
}

impl Eku {
    /// Wraps `oid`, naming it if it is in the catalogue.
    #[must_use]
    pub fn new(oid: ObjectId) -> Self {
        let name = lookup(&oid).map(|k| k.name);
        Self { oid, name }
    }

    /// Encodes the EKU as `01<len><oid_hex>` for OS code integrity policy, or `None` if >127 octets.
    #[must_use]
    pub fn os_policy_value(&self) -> Option<String> {
        let body = self.oid.as_bytes();
        let len = u8::try_from(body.len()).ok().filter(|l| *l < 0x80)?;
        let mut out = format!("01{len:02X}");
        for b in body {
            out.push_str(&format!("{b:02X}"));
        }
        Some(out)
    }
}

impl Serialize for Eku {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Eku", 3)?;
        st.serialize_field("oid", &self.oid)?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("os_policy_value", &self.os_policy_value())?;
        st.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_and_os_policy_values() {
        for (i, known) in CATALOGUE.iter().enumerate() {
            assert_eq!(known.id().to_string(), known.dotted, "{}", known.name);
            assert_eq!(ObjectId::from_dotted(known.dotted), Some(known.id()));
            assert!(
                CATALOGUE.iter().skip(i + 1).all(|k| k.oid != known.oid),
                "dup {}",
                known.dotted
            );
            assert_eq!(lookup(&known.id()), Some(known));
        }
        let oid = ObjectId::from_dotted("1.2.3.4.5.6").unwrap();
        assert_eq!(Eku::new(oid.clone()), Eku { oid, name: None });

        let val = |k: KnownEku| Eku::new(k.id()).os_policy_value().unwrap();
        assert_eq!(val(HARDWARE_CERTIFICATION), "010A2B0601040182370A0305");
        assert_eq!(val(OS_COMPONENT), "010A2B0601040182370A0306");
        assert_eq!(val(EARLY_LAUNCH_ANTIMALWARE), "010A2B0601040182373D0401");
        assert_eq!(val(CODE_SIGNING), "01082B06010505070303");
        assert_eq!(
            Eku::new(ObjectId::from_der(&[0x2b; 128])).os_policy_value(),
            None
        );
        assert!(
            Eku::new(ObjectId::from_der(&[0x2b; 127]))
                .os_policy_value()
                .unwrap()
                .starts_with("017F")
        );
    }
}
