//! Reading what the Chrome Web Store sends: CRX3 packages, and the zip inside.

use ring::signature::{UnparsedPublicKey, RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY};
use sha2::{Digest as _, Sha256};

use super::clean_path;

/// What a CRX3 signature covers, ahead of the lengths and the archive.
const SIGNATURE_CONTEXT: &[u8] = b"CRX3 SignedData\x00";
/// The most a package may unpack to, and the most files it may have.
const MAX_UNPACKED: u64 = 2 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 100_000;

/// The extension id Chromium derives from a public key.
pub(super) fn id_of_key(der: &[u8]) -> String {
    Sha256::digest(der)[..16]
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .map(|digit| char::from(b'a' + digit))
        .collect()
}

/// Reads a protobuf varint, moving `at` past it.
fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The length-delimited fields of a protobuf message, as (number, bytes).
fn fields(message: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < message.len() {
        let tag = varint(message, &mut at)?;
        match tag & 7 {
            0 => {
                varint(message, &mut at)?;
            }
            2 => {
                let length = varint(message, &mut at)? as usize;
                let end = at.checked_add(length)?;
                found.push((tag >> 3, message.get(at..end)?));
                at = end;
            }
            _ => return None,
        }
    }
    Some(found)
}

fn field<'a>(message: &[(u64, &'a [u8])], number: u64) -> Option<&'a [u8]> {
    message
        .iter()
        .find(|(found, _)| *found == number)
        .map(|(_, bytes)| *bytes)
}

/// One DER element at the start of `bytes`: its tag, its contents, and what
/// follows it.
fn der(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let digits = usize::from(first & 0x7f);
        if digits == 0 || digits > 4 {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(digits)?;
        let length = digits
            .iter()
            .fold(0, |length, digit| length << 8 | usize::from(*digit));
        (length, rest)
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((tag, content, rest))
}

/// The RSA key inside a public key in the form CRX files carry it, a DER
/// SubjectPublicKeyInfo, as the bare form `ring` reads.
fn rsa_key_of(public_key: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    const BIT_STRING: u8 = 0x03;
    const OBJECT_ID: u8 = 0x06;
    // 1.2.840.113549.1.1.1, rsaEncryption.
    const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let (SEQUENCE, info, _) = der(public_key)? else {
        return None;
    };
    let (SEQUENCE, algorithm, rest) = der(info)? else {
        return None;
    };
    let (OBJECT_ID, RSA_ENCRYPTION, _) = der(algorithm)? else {
        return None;
    };
    let (BIT_STRING, key, _) = der(rest)? else {
        return None;
    };
    key.strip_prefix(&[0])
}

/// Checks a package's RSA signature: over the context, the length of the
/// signed header, the signed header, and the archive.
fn signature_holds(public_key: &[u8], signature: &[u8], signed: &[u8], archive: &[u8]) -> bool {
    let Some(key) = rsa_key_of(public_key) else {
        return false;
    };
    let Ok(length) = u32::try_from(signed.len()) else {
        return false;
    };
    let message = [SIGNATURE_CONTEXT, &length.to_le_bytes(), signed, archive].concat();
    // Web Store keys from the first years are 1024 bits, LastPass's among them,
    // and Chromium takes those.
    UnparsedPublicKey::new(&RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, key)
        .verify(&message, signature)
        .is_ok()
}

/// Splits a CRX3 package into the extension's public key and its zip, checking
/// that it is the package asked for and that the holder of that key signed it.
/// An id is the hash of a key, so a package that passes cannot have been
/// changed, whoever handled it on the way.
pub(super) fn open_crx<'a>(crx: &'a [u8], id: &str) -> Result<(&'a [u8], &'a [u8]), String> {
    const CRX_PROOF_RSA: u64 = 2;
    const CRX_SIGNED_DATA: u64 = 10000;
    const SIGNED_CRX_ID: u64 = 1;
    const PROOF_KEY: u64 = 1;
    const PROOF_SIGNATURE: u64 = 2;
    let bad = || "the download is not a valid extension package".to_string();
    if crx.get(..4) != Some(b"Cr24") || crx.get(4..8) != Some(&3u32.to_le_bytes()) {
        return Err(bad());
    }
    let length: [u8; 4] = crx
        .get(8..12)
        .ok_or_else(bad)?
        .try_into()
        .map_err(|_| bad())?;
    let end = 12 + u32::from_le_bytes(length) as usize;
    let header = fields(crx.get(12..end).ok_or_else(bad)?).ok_or_else(bad)?;
    let signed = field(&header, CRX_SIGNED_DATA).ok_or_else(bad)?;
    let declared = fields(signed)
        .and_then(|data| field(&data, SIGNED_CRX_ID))
        .ok_or_else(bad)?;
    let (key, signature) = header
        .iter()
        .filter(|(number, _)| *number == CRX_PROOF_RSA)
        .filter_map(|(_, proof)| {
            let proof = fields(proof)?;
            Some((field(&proof, PROOF_KEY)?, field(&proof, PROOF_SIGNATURE)?))
        })
        .find(|(key, _)| Sha256::digest(key)[..16] == *declared)
        .ok_or_else(bad)?;
    if id_of_key(key) != id {
        return Err("the download is a different extension from the one asked for".into());
    }
    let archive = &crx[end..];
    if !signature_holds(key, signature, signed, archive) {
        return Err("the download's signature does not match its contents".into());
    }
    Ok((key, archive))
}

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    let bytes: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
    Some(usize::from(u16::from_le_bytes(bytes)))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Reads a zip's table of contents and refuses it if unpacking could leave
/// the folder or fill the disk: names that climb out, symbolic links, and more
/// than any extension needs. `unzip` has its own defences, but this holds
/// whichever version of it the Mac has.
pub(super) fn check_zip(zip: &[u8]) -> Result<(), String> {
    const END_SIGNATURE: &[u8] = b"PK\x05\x06";
    const ENTRY_SIGNATURE: u32 = 0x0201_4b50;
    const END_SIZE: usize = 22;
    const ENTRY_SIZE: usize = 46;
    const FILE_KIND: u32 = 0o170000;
    const SYMBOLIC_LINK: u32 = 0o120000;
    let bad = || "the package could not be unpacked".to_string();

    let search_from = zip.len().saturating_sub(END_SIZE + usize::from(u16::MAX));
    let end = zip[search_from..]
        .windows(END_SIGNATURE.len())
        .rposition(|window| window == END_SIGNATURE)
        .map(|at| at + search_from)
        .ok_or_else(bad)?;
    let count = u16_at(zip, end + 10).ok_or_else(bad)?;
    let mut at = u32_at(zip, end + 16).ok_or_else(bad)? as usize;
    // Past what a plain zip can say, which no extension package needs.
    if count == usize::from(u16::MAX) || at == u32::MAX as usize {
        return Err("the package is too large".into());
    }

    let mut total: u64 = 0;
    for _ in 0..count {
        if u32_at(zip, at) != Some(ENTRY_SIGNATURE) {
            return Err(bad());
        }
        let size = u32_at(zip, at + 24).ok_or_else(bad)?;
        let name_length = u16_at(zip, at + 28).ok_or_else(bad)?;
        let extra_length = u16_at(zip, at + 30).ok_or_else(bad)?;
        let comment_length = u16_at(zip, at + 32).ok_or_else(bad)?;
        let attributes = u32_at(zip, at + 38).ok_or_else(bad)?;
        let name_at = at + ENTRY_SIZE;
        let name = zip.get(name_at..name_at + name_length).ok_or_else(bad)?;
        let name = std::str::from_utf8(name).map_err(|_| bad())?;
        if clean_path(name.trim_end_matches('/')).is_none() {
            return Err(format!("the package has an unsafe file name ({name})"));
        }
        if (attributes >> 16) & FILE_KIND == SYMBOLIC_LINK {
            return Err("it contains a symbolic link".into());
        }
        total += u64::from(size);
        at = name_at + name_length + extra_length + comment_length;
    }
    if total > MAX_UNPACKED || count > MAX_FILES {
        return Err("the package is too large".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rsa::{pkcs8::EncodePublicKey as _, traits::SignatureScheme as _, Pkcs1v15Sign};

    use super::*;

    fn field(number: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tag = number << 3 | 2;
        while tag >= 0x80 {
            out.push((tag & 0x7f) as u8 | 0x80);
            tag >>= 7;
        }
        out.push(tag as u8);
        let mut length = body.len();
        while length >= 0x80 {
            out.push((length & 0x7f) as u8 | 0x80);
            length >>= 7;
        }
        out.push(length as u8);
        out.extend_from_slice(body);
        out
    }

    struct Publisher {
        private: rsa::RsaPrivateKey,
        public_key: Vec<u8>,
    }

    impl Publisher {
        fn new(bits: usize) -> Self {
            let private = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), bits).unwrap();
            let public_key = private
                .to_public_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            Self {
                private,
                public_key,
            }
        }

        fn id(&self) -> String {
            id_of_key(&self.public_key)
        }

        /// A package as the Web Store builds one: a signed header naming the
        /// extension, and a proof over that and the archive.
        fn package(&self, archive: &[u8]) -> Vec<u8> {
            let crx_id = &Sha256::digest(&self.public_key)[..16];
            let signed = field(1, crx_id);
            let message = [
                SIGNATURE_CONTEXT,
                &(signed.len() as u32).to_le_bytes(),
                &signed,
                archive,
            ]
            .concat();
            let signature = Pkcs1v15Sign::new::<Sha256>()
                .sign(
                    None::<&mut rand::rngs::ThreadRng>,
                    &self.private,
                    &Sha256::digest(&message),
                )
                .unwrap();
            let proof = [field(1, &self.public_key), field(2, &signature)].concat();
            let header = [field(2, &proof), field(10000, &signed)].concat();
            let mut crx = b"Cr24".to_vec();
            crx.extend(3u32.to_le_bytes());
            crx.extend((header.len() as u32).to_le_bytes());
            crx.extend(&header);
            crx.extend(archive);
            crx
        }
    }

    #[test]
    fn a_signed_package_opens_as_the_extension_asked_for() {
        let publisher = Publisher::new(2048);
        let crx = publisher.package(b"archive");
        let (key, archive) = open_crx(&crx, &publisher.id()).unwrap();
        assert_eq!(key, publisher.public_key);
        assert_eq!(archive, b"archive");
        assert!(open_crx(&crx, "odlameecjipmbmbejkplpemijjgpljce").is_err());
        assert!(open_crx(b"not a package", &publisher.id()).is_err());
    }

    #[test]
    fn a_changed_archive_breaks_the_signature() {
        let publisher = Publisher::new(2048);
        let mut crx = publisher.package(b"archive");
        *crx.last_mut().unwrap() ^= 1;
        let error = open_crx(&crx, &publisher.id()).unwrap_err();
        assert!(error.contains("signature"), "{error}");
    }

    #[test]
    fn a_changed_header_breaks_the_signature() {
        let publisher = Publisher::new(2048);
        let crx = publisher.package(b"archive");
        // Its last byte before the archive is the end of the signed id.
        let mut tampered = crx.clone();
        let end = tampered.len() - b"archive".len();
        tampered[end - 1] ^= 1;
        assert!(open_crx(&tampered, &publisher.id()).is_err());
    }

    #[test]
    fn a_new_signature_cannot_pass_for_the_real_publisher() {
        let (real, forger) = (Publisher::new(2048), Publisher::new(2048));
        let forged = forger.package(b"archive");
        assert!(open_crx(&forged, &real.id()).is_err());
    }

    #[test]
    fn a_proof_with_the_right_key_and_someone_elses_signature_fails() {
        let (real, forger) = (Publisher::new(2048), Publisher::new(2048));
        let genuine = real.package(b"archive");
        let forged_archive = b"evil".as_slice();
        // The real key and id, but signed by someone else.
        let crx_id = &Sha256::digest(&real.public_key)[..16];
        let signed = field(1, crx_id);
        let message = [
            SIGNATURE_CONTEXT,
            &(signed.len() as u32).to_le_bytes(),
            &signed,
            forged_archive,
        ]
        .concat();
        let signature = Pkcs1v15Sign::new::<Sha256>()
            .sign(
                None::<&mut rand::rngs::ThreadRng>,
                &forger.private,
                &Sha256::digest(&message),
            )
            .unwrap();
        let proof = [field(1, &real.public_key), field(2, &signature)].concat();
        let header = [field(2, &proof), field(10000, &signed)].concat();
        let mut crx = b"Cr24".to_vec();
        crx.extend(3u32.to_le_bytes());
        crx.extend((header.len() as u32).to_le_bytes());
        crx.extend(&header);
        crx.extend(forged_archive);
        assert!(open_crx(&genuine, &real.id()).is_ok());
        let error = open_crx(&crx, &real.id()).unwrap_err();
        assert!(error.contains("signature"), "{error}");
    }

    #[test]
    fn an_old_short_key_still_counts() {
        let publisher = Publisher::new(1024);
        let crx = publisher.package(b"archive");
        assert!(open_crx(&crx, &publisher.id()).is_ok());
    }

    #[test]
    fn a_key_that_is_not_rsa_never_verifies() {
        assert!(!signature_holds(b"public-key", b"sig", b"signed", b"zip"));
        assert_eq!(rsa_key_of(&[]), None);
        // The right shape, an EC algorithm.
        let spki = [
            0x30, 0x0e, 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x03,
            0x01, 0x00,
        ];
        assert_eq!(rsa_key_of(&spki), None);
    }

    /// A zip with no file data: only the table of contents is read.
    fn zip(entries: &[(&str, u32, u32)]) -> Vec<u8> {
        let mut table = Vec::new();
        for (name, size, attributes) in entries {
            table.extend(0x0201_4b50u32.to_le_bytes());
            table.extend([0; 20]);
            table.extend(size.to_le_bytes());
            table.extend((name.len() as u16).to_le_bytes());
            table.extend([0; 8]);
            table.extend(attributes.to_le_bytes());
            table.extend([0; 4]);
            table.extend(name.as_bytes());
        }
        let mut out = table.clone();
        out.extend(b"PK\x05\x06");
        out.extend([0; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((table.len() as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend([0; 2]);
        out
    }

    #[test]
    fn an_ordinary_zip_passes() {
        let plain = 0o100644u32 << 16;
        let folder = 0o040755u32 << 16;
        assert_eq!(
            check_zip(&zip(&[
                ("manifest.json", 100, plain),
                ("js/", 0, folder),
                ("js/a.js", 100, plain),
            ])),
            Ok(())
        );
    }

    #[test]
    fn a_zip_cannot_climb_out_of_its_folder() {
        for name in [
            "../evil",
            "a/../../evil",
            "/etc/evil",
            "a\\..\\evil",
            "..\\evil",
        ] {
            assert!(check_zip(&zip(&[(name, 1, 0)])).is_err(), "{name}");
        }
    }

    #[test]
    fn a_zip_cannot_hold_a_symbolic_link() {
        let link = 0o120777u32 << 16;
        let error = check_zip(&zip(&[("link", 10, link)])).unwrap_err();
        assert!(error.contains("symbolic link"), "{error}");
    }

    #[test]
    fn a_zip_cannot_claim_more_than_the_disk_should_hold() {
        let large = (u32::MAX, 0);
        let entries = [
            ("a", large.0, large.1),
            ("b", large.0, large.1),
            ("c", large.0, large.1),
        ];
        assert!(check_zip(&zip(&entries)).is_err());
    }

    #[test]
    fn junk_is_not_a_zip() {
        assert!(check_zip(b"not a zip").is_err());
        assert!(check_zip(b"").is_err());
        let mut cut = zip(&[("manifest.json", 1, 0)]);
        cut.drain(..10);
        assert!(check_zip(&cut).is_err());
    }
}
