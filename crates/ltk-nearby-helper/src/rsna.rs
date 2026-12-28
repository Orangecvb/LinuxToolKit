//! Minimal pure-Rust, zero-`unsafe` IEEE 802.11i WPA2-PSK (CCMP-128, HMAC-SHA1) 4-way handshake
//! primitives for `keep-network-client` (`NL80211_IFTYPE_P2P_CLIENT`).
//!
//! Why this exists: stock Ubuntu 24.04 `wpa_supplicant 2.10` resets any interface passed to
//! `CreateInterface` back to `NL80211_IFTYPE_STATION`, which hits `-EBUSY` on single-STA cards
//! such as Intel AX201 (`#{ managed } <= 1`) when `wlp0s20f3` is already associated. Using
//! `NL80211_CMD_CONNECT` + `NL80211_ATTR_CONTROL_PORT_OVER_NL80211` directly on our dedicated
//! `P2P-client` interface keeps the primary STA connection completely untouched.

use aes::Aes128;
use cipher::{BlockDecrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

/// Standard 22-byte WPA2-PSK / CCMP-128 RSN Information Element (tag 0x30).
pub const RSN_IE_WPA2_PSK_CCMP: [u8; 22] = [
    0x30, 0x14, // RSN IE, length 20
    0x01, 0x00, // Version 1
    0x00, 0x0f, 0xac, 0x04, // Group cipher: CCMP-128
    0x01, 0x00, // Pairwise cipher count: 1
    0x00, 0x0f, 0xac, 0x04, // Pairwise cipher: CCMP-128
    0x01, 0x00, // AKM count: 1
    0x00, 0x0f, 0xac, 0x02, // AKM: PSK (HMAC-SHA1-128)
    0x00, 0x00, // RSN capabilities
];

/// IEEE 802.11 cipher suite selector for CCMP-128 (`00-0F-AC:4`).
pub const CIPHER_SUITE_CCMP128: u32 = 0x000f_ac04;
/// IEEE 802.11 AKM suite selector for PSK (`00-0F-AC:2`).
pub const AKM_SUITE_PSK: u32 = 0x000f_ac02;

pub const KEY_INFO_VERSION_HMAC_SHA1_AES: u16 = 2;
pub const KEY_INFO_PAIRWISE: u16 = 1 << 3;
pub const KEY_INFO_INSTALL: u16 = 1 << 6;
pub const KEY_INFO_ACK: u16 = 1 << 7;
pub const KEY_INFO_MIC: u16 = 1 << 8;
pub const KEY_INFO_SECURE: u16 = 1 << 9;
pub const KEY_INFO_ENC_KEY_DATA: u16 = 1 << 12;
const M1_KEY_INFO: u16 = KEY_INFO_VERSION_HMAC_SHA1_AES | KEY_INFO_PAIRWISE | KEY_INFO_ACK;
const M3_KEY_INFO: u16 =
    M1_KEY_INFO | KEY_INFO_INSTALL | KEY_INFO_MIC | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA;
const EAPOL_KEY_HEADER_LEN: usize = 99;

/// Parsed EAPOL-Key frame (without Ethernet or 802.11 header).
pub struct EapolKeyFrame {
    pub protocol_version: u8,
    pub replay_counter: [u8; 8],
    pub nonce: [u8; 32],
    pub rsc: [u8; 8],
    pub key_data: Zeroizing<Vec<u8>>,
    key_info: u16,
    key_len: u16,
}

impl EapolKeyFrame {
    pub fn is_m1(&self) -> bool {
        self.key_info == M1_KEY_INFO && self.key_len == 16 && self.nonce != [0; 32]
    }

    pub fn is_m1_retry_of(&self, m1: &Self) -> bool {
        self.is_m1() && self.nonce == m1.nonce && self.replay_counter >= m1.replay_counter
    }

    pub fn is_m3_for(&self, m1: &Self) -> bool {
        self.key_info == M3_KEY_INFO
            && self.key_len == 16
            && self.nonce == m1.nonce
            && self.replay_counter > m1.replay_counter
    }
}

fn new_hmac(key: &[u8]) -> Result<HmacSha1, String> {
    <HmacSha1 as Mac>::new_from_slice(key).map_err(|_| "HMAC-SHA1 key init failed".to_string())
}

/// Derives the 32-byte WPA2-PSK Pairwise Master Key using PBKDF2-HMAC-SHA1 (4096 iterations).
pub fn pbkdf2_pmk(passphrase: &[u8], ssid: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut pmk = Zeroizing::new([0u8; 32]);
    let mut block_idx = 1u32;
    let mut out_off = 0usize;
    while out_off < 32 {
        let Ok(mut mac) = new_hmac(passphrase) else {
            return pmk;
        };
        mac.update(ssid);
        mac.update(&block_idx.to_be_bytes());
        let mut u = Zeroizing::new(<[u8; 20]>::from(mac.finalize().into_bytes()));
        let mut t = Zeroizing::new(*u);
        for _ in 1..4096 {
            let Ok(mut mac_i) = new_hmac(passphrase) else {
                return pmk;
            };
            mac_i.update(&u[..]);
            *u = mac_i.finalize().into_bytes().into();
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        let take = (32 - out_off).min(20);
        pmk[out_off..out_off + take].copy_from_slice(&t[..take]);
        out_off += take;
        block_idx += 1;
    }
    pmk
}

/// Derives the 48-byte WPA2-CCMP Pairwise Transient Key: `KCK[0..16] | KEK[16..32] | TK[32..48]`.
pub fn derive_ptk(
    pmk: &[u8; 32],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> Zeroizing<[u8; 48]> {
    let mut b = Zeroizing::new([0u8; 76]);
    if aa < spa {
        b[0..6].copy_from_slice(aa);
        b[6..12].copy_from_slice(spa);
    } else {
        b[0..6].copy_from_slice(spa);
        b[6..12].copy_from_slice(aa);
    }
    if anonce < snonce {
        b[12..44].copy_from_slice(anonce);
        b[44..76].copy_from_slice(snonce);
    } else {
        b[12..44].copy_from_slice(snonce);
        b[44..76].copy_from_slice(anonce);
    }

    let label = b"Pairwise key expansion\0";
    let mut out = Zeroizing::new([0u8; 48]);
    let mut offset = 0usize;
    let mut counter = 0u8;
    while offset < 48 {
        let Ok(mut mac) = new_hmac(pmk) else {
            return out;
        };
        mac.update(label);
        mac.update(&b[..]);
        mac.update(&[counter]);
        let digest = Zeroizing::new(<[u8; 20]>::from(mac.finalize().into_bytes()));
        let take = (48 - offset).min(20);
        out[offset..offset + take].copy_from_slice(&digest[..take]);
        offset += take;
        counter += 1;
    }
    out
}

/// Computes the 16-byte EAPOL-Key HMAC-SHA1-128 MIC over `frame` (MIC field must be zeroed).
pub fn compute_mic_sha1_128(kck: &[u8; 16], frame: &[u8]) -> [u8; 16] {
    let Ok(mut mac) = new_hmac(kck) else {
        return [0u8; 16];
    };
    mac.update(frame);
    let digest = Zeroizing::new(<[u8; 20]>::from(mac.finalize().into_bytes()));
    let mut mic = [0u8; 16];
    mic.copy_from_slice(&digest[..16]);
    mic
}

/// Constant-time verification of an EAPOL-Key frame's MIC.
pub fn verify_mic_sha1_128(kck: &[u8; 16], raw_frame: &[u8]) -> Result<(), String> {
    let mut copy = Zeroizing::new(eapol_key_payload(raw_frame)?.to_vec());
    let mut expected = [0u8; 16];
    expected.copy_from_slice(&copy[81..97]);
    copy[81..97].fill(0);
    let computed = compute_mic_sha1_128(kck, &copy);
    if computed.ct_eq(&expected).into() {
        Ok(())
    } else {
        Err("EAPOL-Key MIC mismatch (wrong passphrase or corrupted handshake)".into())
    }
}

/// RFC 3394 Section 2.2.2 AES-128 Key Unwrap.
pub fn aes_key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return Err(format!("invalid AES key-wrap length {}", wrapped.len()));
    }
    let n = (wrapped.len() / 8) - 1;
    let cipher = Aes128::new(kek.into());
    let mut a = Zeroizing::new([0u8; 8]);
    a.copy_from_slice(&wrapped[..8]);
    let mut r = Zeroizing::new(wrapped[8..].to_vec());
    let mut block = Zeroizing::new([0u8; 16]);
    for j in (0..=5).rev() {
        for i in (1..=n).rev() {
            let t = (n * j + i) as u64;
            let mut a_xor = Zeroizing::new(*a);
            for (ab, tb) in a_xor.iter_mut().zip(t.to_be_bytes().iter()) {
                *ab ^= *tb;
            }
            block[..8].copy_from_slice(&a_xor[..]);
            let r_off = (i - 1) * 8;
            block[8..16].copy_from_slice(&r[r_off..r_off + 8]);
            cipher.decrypt_block((&mut *block).into());
            a.copy_from_slice(&block[..8]);
            r[r_off..r_off + 8].copy_from_slice(&block[8..16]);
        }
    }
    const IV: [u8; 8] = [0xa6; 8];
    if a.ct_eq(&IV).into() {
        Ok(r)
    } else {
        Err("AES key-wrap integrity check failed".into())
    }
}

fn eapol_key_payload(frame: &[u8]) -> Result<&[u8], String> {
    if frame.len() < EAPOL_KEY_HEADER_LEN {
        return Err(format!("EAPOL frame too short ({} bytes)", frame.len()));
    }
    if !matches!(frame[0], 1..=3) || frame[1] != 3 || frame[4] != 2 {
        return Err("unsupported EAPOL version, type, or RSN descriptor".into());
    }
    let eapol_len = 4 + usize::from(u16::from_be_bytes([frame[2], frame[3]]));
    let key_data_len = usize::from(u16::from_be_bytes([frame[97], frame[98]]));
    if eapol_len != EAPOL_KEY_HEADER_LEN + key_data_len || eapol_len > frame.len() {
        return Err("inconsistent EAPOL-Key body and key data lengths".into());
    }
    // Link-layer padding is outside the declared EAPOL payload and MIC coverage.
    Ok(&frame[..eapol_len])
}

/// Parses a raw EAPOL-Key frame (starting at protocol version byte).
pub fn parse_eapol_key(frame: &[u8]) -> Result<EapolKeyFrame, String> {
    let frame = eapol_key_payload(frame)?;
    let key_info = u16::from_be_bytes([frame[5], frame[6]]);
    let key_len = u16::from_be_bytes([frame[7], frame[8]]);
    let mut replay_counter = [0u8; 8];
    replay_counter.copy_from_slice(&frame[9..17]);
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&frame[17..49]);
    let mut rsc = [0u8; 8];
    rsc.copy_from_slice(&frame[65..73]);
    let key_data = Zeroizing::new(frame[EAPOL_KEY_HEADER_LEN..].to_vec());
    Ok(EapolKeyFrame {
        protocol_version: frame[0],
        key_info,
        key_len,
        replay_counter,
        nonce,
        rsc,
        key_data,
    })
}

fn build_eapol_key(
    protocol_version: u8,
    key_info: u16,
    replay_counter: &[u8; 8],
    nonce: &[u8; 32],
    key_data: &[u8],
    kck: &[u8; 16],
) -> Vec<u8> {
    let body_len = 95 + key_data.len();
    let mut frame = Vec::with_capacity(4 + body_len);
    frame.push(protocol_version.max(1));
    frame.push(3); // EAPOL-Key
    frame.extend_from_slice(&(body_len as u16).to_be_bytes());
    frame.push(2); // RSN Key Descriptor
    frame.extend_from_slice(&key_info.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // Key Length = 0 for supplicant M2/M4
    frame.extend_from_slice(replay_counter);
    frame.extend_from_slice(nonce);
    frame.extend_from_slice(&[0u8; 16]); // Key IV
    frame.extend_from_slice(&[0u8; 8]); // Key RSC
    frame.extend_from_slice(&[0u8; 8]); // Reserved
    frame.extend_from_slice(&[0u8; 16]); // MIC placeholder
    frame.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
    frame.extend_from_slice(key_data);
    let mic = compute_mic_sha1_128(kck, &frame);
    frame[81..97].copy_from_slice(&mic);
    frame
}

/// Builds EAPOL-Key Message 2/4.
pub fn build_m2_frame(
    protocol_version: u8,
    replay_counter: &[u8; 8],
    snonce: &[u8; 32],
    rsn_ie: &[u8],
    kck: &[u8; 16],
) -> Vec<u8> {
    let key_info = KEY_INFO_VERSION_HMAC_SHA1_AES | KEY_INFO_PAIRWISE | KEY_INFO_MIC;
    build_eapol_key(
        protocol_version,
        key_info,
        replay_counter,
        snonce,
        rsn_ie,
        kck,
    )
}

/// Builds EAPOL-Key Message 4/4.
pub fn build_m4_frame(protocol_version: u8, replay_counter: &[u8; 8], kck: &[u8; 16]) -> Vec<u8> {
    let key_info =
        KEY_INFO_VERSION_HMAC_SHA1_AES | KEY_INFO_PAIRWISE | KEY_INFO_MIC | KEY_INFO_SECURE;
    build_eapol_key(
        protocol_version,
        key_info,
        replay_counter,
        &[0u8; 32],
        &[],
        kck,
    )
}

/// Checks the GO's advertised RSN parameters and extracts its single CCMP-128 GTK.
pub fn validate_m3_key_data(
    mut key_data: &[u8],
    advertised_rsn_ie: &[u8],
) -> Result<(u8, Zeroizing<[u8; 16]>), String> {
    let mut gtk = None;
    let mut rsn_seen = false;
    while let Some((&tag, rest)) = key_data.split_first() {
        // RSN key-data padding uses a vendor-specific marker followed by zero bytes.
        if matches!(tag, 0xdd | 0) && rest.iter().all(|&byte| byte == 0) {
            break;
        }
        let Some((&len, rest)) = rest.split_first() else {
            return Err("truncated EAPOL-Key data element header".into());
        };
        let Some((body, remaining)) = rest.split_at_checked(usize::from(len)) else {
            return Err("truncated EAPOL-Key data element".into());
        };
        if tag == 0x30 {
            if rsn_seen || &key_data[..2 + usize::from(len)] != advertised_rsn_ie {
                return Err("EAPOL-Key Message 3 RSN IE does not match the selected GO".into());
            }
            rsn_seen = true;
        }
        key_data = remaining;
        if tag != 0xdd || !body.starts_with(&[0x00, 0x0f, 0xac, 0x01]) {
            continue;
        }
        if gtk.is_some() || body.len() != 22 {
            return Err("duplicate or invalid-length CCMP-128 GTK KDE".into());
        }
        let mut key = Zeroizing::new([0u8; 16]);
        key.copy_from_slice(&body[6..]);
        gtk = Some((body[4] & 0x03, key));
    }
    if !rsn_seen {
        return Err("RSN IE missing from EAPOL-Key Message 3".into());
    }
    gtk.ok_or_else(|| "GTK KDE missing from EAPOL-Key Message 3".into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_matches_ieee_802_11_vector() {
        let pmk = pbkdf2_pmk(b"password", b"IEEE");
        assert_eq!(
            hex(&pmk[..]),
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        );
    }

    #[test]
    fn aes_unwrap_matches_rfc3394_vector() {
        let kek = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let wrapped = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
            0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];
        let unwrapped = aes_key_unwrap(&kek, &wrapped).expect("RFC 3394 unwrap");
        assert_eq!(hex(&unwrapped), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn mic_roundtrip_and_tamper_rejected() {
        let kck = [0x42u8; 16];
        let mut m2 = build_m2_frame(
            2,
            &[0, 0, 0, 0, 0, 0, 0, 1],
            &[0xaa; 32],
            &RSN_IE_WPA2_PSK_CCMP,
            &kck,
        );
        assert!(verify_mic_sha1_128(&kck, &m2).is_ok());
        m2.extend_from_slice(&[0; 4]);
        assert!(verify_mic_sha1_128(&kck, &m2).is_ok());
        m2[20] ^= 0x01;
        assert!(verify_mic_sha1_128(&kck, &m2).is_err());
    }

    #[test]
    fn eapol_key_data_must_fit_declared_body() {
        let nonce = [1; 32];
        let kck = [1; 16];
        let mut frame = build_m2_frame(2, &1_u64.to_be_bytes(), &nonce, &[1, 2], &kck);
        assert_eq!(
            &parse_eapol_key(&frame).expect("valid frame").key_data[..],
            &[1, 2]
        );
        frame[3] -= 1;
        assert!(parse_eapol_key(&frame).is_err());
        assert!(verify_mic_sha1_128(&kck, &frame).is_err());
        frame[3] += 2;
        assert!(parse_eapol_key(&frame).is_err());
    }

    #[test]
    fn peer_messages_require_the_expected_state_and_key_parameters() {
        fn incoming(flags: u16, counter: u64, nonce: [u8; 32]) -> EapolKeyFrame {
            let mut frame =
                build_eapol_key(2, flags, &counter.to_be_bytes(), &nonce, &[], &[1; 16]);
            frame[7..9].copy_from_slice(&16_u16.to_be_bytes());
            parse_eapol_key(&frame).expect("valid frame header")
        }

        let nonce = [7; 32];
        let m1 = incoming(M1_KEY_INFO, 5, nonce);
        assert!(m1.is_m1());
        assert!(incoming(M1_KEY_INFO, 5, nonce).is_m1_retry_of(&m1));
        let retry = incoming(M1_KEY_INFO, 6, nonce);
        assert!(retry.is_m1_retry_of(&m1));
        assert!(!m1.is_m1_retry_of(&retry));
        assert!(!incoming(M1_KEY_INFO, 6, [8; 32]).is_m1_retry_of(&m1));
        assert!(!incoming(M1_KEY_INFO, 6, [0; 32]).is_m1());
        assert!(incoming(M3_KEY_INFO, 7, nonce).is_m3_for(&retry));
        assert!(!incoming(M3_KEY_INFO, 6, nonce).is_m3_for(&retry));
        assert!(!incoming(M3_KEY_INFO, 4, nonce).is_m3_for(&retry));
        assert!(!incoming(M3_KEY_INFO, 7, [8; 32]).is_m3_for(&retry));
        assert!(!incoming(M3_KEY_INFO ^ KEY_INFO_ENC_KEY_DATA, 7, nonce).is_m3_for(&retry));
        assert!(!incoming(M3_KEY_INFO ^ 1, 7, nonce).is_m3_for(&retry));
        let mut wrong_key_length = incoming(M3_KEY_INFO, 7, nonce);
        wrong_key_length.key_len = 32;
        assert!(!wrong_key_length.is_m3_for(&retry));
    }

    #[test]
    fn extract_gtk_from_kde_with_padding() {
        let mut kd = RSN_IE_WPA2_PSK_CCMP.to_vec();
        kd.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x02, 0x00]);
        kd.extend_from_slice(&[0x11; 16]);
        kd.push(0xdd);
        kd.push(0x00);
        let (kid, gtk) = validate_m3_key_data(&kd, &RSN_IE_WPA2_PSK_CCMP).expect("gtk");
        assert_eq!(kid, 2);
        assert_eq!(&gtk[..], &[0x11; 16]);
    }

    #[test]
    fn m3_rejects_invalid_gtk_and_unbound_rsn_information() {
        let mut data = RSN_IE_WPA2_PSK_CCMP.to_vec();
        data.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x02, 0x00]);
        data.extend_from_slice(&[0x11; 16]);
        let rsn_len = RSN_IE_WPA2_PSK_CCMP.len();
        let mut advertised = RSN_IE_WPA2_PSK_CCMP;
        advertised[21] ^= 1;
        assert!(validate_m3_key_data(&data, &advertised).is_err());
        assert!(validate_m3_key_data(&data[rsn_len..], &RSN_IE_WPA2_PSK_CCMP).is_err());
        assert!(validate_m3_key_data(&data[..data.len() - 1], &RSN_IE_WPA2_PSK_CCMP).is_err());
        data.extend_from_within(rsn_len..);
        assert!(validate_m3_key_data(&data, &RSN_IE_WPA2_PSK_CCMP).is_err());
    }

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }
}
