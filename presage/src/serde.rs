pub(crate) mod serde_profile_key {

    use base64::{engine::general_purpose, Engine};
    use libsignal_service::prelude::ProfileKey;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S>(profile_key: &ProfileKey, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&general_purpose::STANDARD.encode(profile_key.bytes))
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<ProfileKey, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes: [u8; 32] = general_purpose::STANDARD
            .decode(<&str>::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)?
            .try_into()
            .map_err(|e: Vec<u8>| serde::de::Error::invalid_length(e.len(), &"32 bytes"))?;
        Ok(ProfileKey::create(bytes))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_serialize_deserialize() {
            let profile_key = ProfileKey {
                bytes: *b"kaijpqxdvaiaeaulmsrozckjkgbpjowc",
            };
            let mut serializer = serde_json::Serializer::new(Vec::new());
            serialize(&profile_key, &mut serializer).unwrap();
            let json = String::from_utf8(serializer.into_inner()).unwrap();
            assert_eq!(json, "\"a2FpanBxeGR2YWlhZWF1bG1zcm96Y2tqa2dicGpvd2M=\"");

            let mut deserializer = serde_json::Deserializer::from_slice(json.as_bytes());
            let profile_key2: ProfileKey = deserialize(&mut deserializer).unwrap();
            assert_eq!(profile_key.bytes, profile_key2.bytes);
        }
    }
}

/// Reads the two shapes the stored `phone_number` fields have had: the
/// E.164 string a build without the `phonenumber` feature writes, and
/// the `phonenumber::PhoneNumber` struct a build with it wrote before.
/// Without this a store written by the older build fails to load.
#[cfg(not(feature = "phonenumber"))]
pub(crate) mod serde_e164_compat {

    use libsignal_service::protocol::E164;
    use serde::{Deserialize, Deserializer, Serializer};

    /// The country code of `phonenumber::PhoneNumber`, serialized as a
    /// struct with the numeric value and the source it was parsed from.
    #[derive(Deserialize)]
    struct Code {
        value: u16,
    }

    /// The national number of `phonenumber::PhoneNumber`. Its `value`
    /// packs the count of leading zeros into the top eight bits
    /// (phonenumber 0.3 src/national_number.rs, `NationalNumber::new`).
    #[derive(Deserialize)]
    struct National {
        value: u64,
    }

    #[derive(Deserialize)]
    struct Parsed {
        code: Code,
        national: National,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        E164(String),
        Parsed(Parsed),
    }

    impl Stored {
        fn into_e164<E: serde::de::Error>(self) -> Result<E164, E> {
            let text = match self {
                Stored::E164(text) => text,
                Stored::Parsed(number) => {
                    let zeros = (number.national.value >> 56) as usize;
                    let national = number.national.value & 0x00ff_ffff_ffff_ffff;
                    format!("+{}{}{national}", number.code.value, "0".repeat(zeros))
                }
            };
            text.parse().map_err(serde::de::Error::custom)
        }
    }

    pub(crate) fn serialize<S>(phone_number: &E164, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&phone_number.to_string())
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<E164, D::Error>
    where
        D: Deserializer<'de>,
    {
        Stored::deserialize(deserializer)?.into_e164()
    }

    pub(crate) mod optional {

        use libsignal_service::protocol::E164;
        use serde::{Deserialize, Deserializer, Serializer};

        use super::Stored;

        pub(crate) fn serialize<S>(
            phone_number: &Option<E164>,
            serializer: S,
        ) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            match phone_number {
                Some(phone_number) => serializer.serialize_str(&phone_number.to_string()),
                None => serializer.serialize_none(),
            }
        }

        pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Option<E164>, D::Error>
        where
            D: Deserializer<'de>,
        {
            match Option::<Stored>::deserialize(deserializer)? {
                Some(stored) => stored.into_e164().map(Some),
                None => Ok(None),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// `+15555550100` as phonenumber 0.3 serialized it.
        const PARSED_555: &str = r#"{"code":{"value":1,"source":"plus"},
            "national":{"value":5555550100},"extension":null,"carrier":null}"#;

        /// `+3905551234567`, an Italian number whose national part keeps
        /// a leading zero, so `national.value` carries a zero count.
        const PARSED_555_LEADING_ZERO: &str = r#"{"code":{"value":39,"source":"plus"},
            "national":{"value":72057599589162503},"extension":null,"carrier":null}"#;

        fn from_json(json: &str) -> E164 {
            let mut deserializer = serde_json::Deserializer::from_str(json);
            deserialize(&mut deserializer).unwrap()
        }

        #[test]
        fn reads_the_e164_string() {
            assert_eq!(from_json(r#""+15555550100""#).to_string(), "+15555550100");
        }

        #[test]
        fn reads_the_parsed_phone_number() {
            assert_eq!(from_json(PARSED_555).to_string(), "+15555550100");
        }

        #[test]
        fn reads_a_parsed_phone_number_with_a_leading_zero() {
            assert_eq!(
                from_json(PARSED_555_LEADING_ZERO).to_string(),
                "+3905551234567"
            );
        }

        #[test]
        fn writes_the_e164_string() {
            let mut serializer = serde_json::Serializer::new(Vec::new());
            serialize(&from_json(PARSED_555), &mut serializer).unwrap();
            assert_eq!(
                String::from_utf8(serializer.into_inner()).unwrap(),
                r#""+15555550100""#
            );
        }

        /// `RegistrationData` flattens `ServiceIds` into the same
        /// document, which routes every other field through serde's
        /// buffering, so the two shapes are checked in place as well.
        #[test]
        fn reads_a_stored_registration_written_by_either_build() {
            use crate::manager::RegistrationData;

            fn registration(phone_number: &str) -> RegistrationData {
                let document = format!(
                    r#"{{"signal_servers":"Production","device_name":"test",
                       "phone_number":{phone_number},
                       "uuid":"00000000-0000-4000-8000-000000000001",
                       "pni":"00000000-0000-4000-8000-000000000002",
                       "password":"test-password","device_id":2,
                       "registration_id":1234,"pni_registration_id":5678,
                       "profile_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}"#
                );
                serde_json::from_str(&document).unwrap()
            }

            assert_eq!(
                registration(PARSED_555).phone_number.to_string(),
                "+15555550100"
            );
            assert_eq!(
                registration(r#""+15555550100""#).phone_number.to_string(),
                "+15555550100"
            );
        }

        #[test]
        fn reads_both_shapes_and_none_when_optional() {
            fn from_json(json: &str) -> Option<E164> {
                let mut deserializer = serde_json::Deserializer::from_str(json);
                optional::deserialize(&mut deserializer).unwrap()
            }

            assert_eq!(
                from_json(r#""+15555550100""#).map(|n| n.to_string()),
                Some("+15555550100".to_owned())
            );
            assert_eq!(
                from_json(PARSED_555).map(|n| n.to_string()),
                Some("+15555550100".to_owned())
            );
            assert_eq!(from_json("null"), None);
        }
    }
}
