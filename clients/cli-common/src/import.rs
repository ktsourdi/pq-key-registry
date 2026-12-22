//! Imported keys: keys generated elsewhere.

use {
    solana_pq_key_registry_interface::scheme::SchemeId,
    solana_pq_key_registry_keys::{keyfile::decode_base64, tree::ImportedKey},
    std::{fs, path::PathBuf, str::FromStr},
};

/// A key generated elsewhere, committed in place of a derived one:
/// `SCHEME_ID:PUBLIC_KEY_FILE:SIGNATURE_FILE`, e.g. `0x0201:fn.pk:fn.sig`. The files hold base64. The signature is the
/// key's holder's signature of the self-check message, which this tool
/// verifies: it cannot sign, as it never sees the secret key.
#[derive(Clone)]
pub struct ImportSpec {
    pub scheme: SchemeId,
    pub public_key: PathBuf,
    pub signature: PathBuf,
}

impl FromStr for ImportSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.splitn(3, ':').collect();
        let [scheme, pk, sig] = parts[..] else {
            return Err("expected SCHEME_ID:PUBLIC_KEY_FILE:SIGNATURE_FILE".into());
        };
        Ok(Self {
            scheme: scheme
                .parse()
                .map_err(|e| format!("scheme {scheme:?}: {e}"))?,
            public_key: pk.into(),
            signature: sig.into(),
        })
    }
}

pub fn read_base64_file(path: &PathBuf) -> Result<Vec<u8>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    decode_base64(text.trim()).ok_or_else(|| format!("{}: not base64", path.display()))
}

impl ImportSpec {
    pub fn load(&self) -> Result<ImportedKey, String> {
        Ok(ImportedKey {
            scheme: self.scheme,
            public_key: read_base64_file(&self.public_key)?,
            self_check_signature: read_base64_file(&self.signature)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_spec_parsing() {
        let spec: ImportSpec = "0x0201:fn.pk:/tmp/a:b.sig".parse().unwrap();
        assert_eq!(spec.scheme, SchemeId::FnDsaR3_512);
        assert_eq!(spec.public_key, PathBuf::from("fn.pk"));
        // Only the first two colons separate fields.
        assert_eq!(spec.signature, PathBuf::from("/tmp/a:b.sig"));
        for bad in ["", "0x0201:a", "0x9999:a:b", "x:a:b"] {
            assert!(bad.parse::<ImportSpec>().is_err(), "{bad:?}");
        }
    }
}
