use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use smpc_crypto::encoding::{array_from_hex, from_hex, to_hex};

/// Bytes that are lowercase hexadecimal text on the wire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hex(pub Vec<u8>);

/// A fixed number of bytes that are lowercase hexadecimal text on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HexArray<const N: usize>(pub [u8; N]);

impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&to_hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        from_hex(&String::deserialize(deserializer)?).map(Self).map_err(D::Error::custom)
    }
}

impl<const N: usize> Serialize for HexArray<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&to_hex(&self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for HexArray<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        array_from_hex(&String::deserialize(deserializer)?).map(Self).map_err(D::Error::custom)
    }
}

impl<const N: usize> std::str::FromStr for HexArray<N> {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        array_from_hex(text).map(Self).map_err(|_| format!("give {N} bytes as lowercase hexadecimal text"))
    }
}
