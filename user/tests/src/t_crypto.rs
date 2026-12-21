//! `vibe-crypto` on the target (aarch64 code generation, under HVF and TCG): one known
//! answer per primitive, the `RANDOM` syscall, and throughput numbers.
//!
//! The exhaustive vector suites run on the host (`cargo test -p vibe-crypto`); these check
//! that the same code computes the same answers here.
//!
//! `cargo xtask test --no-rng` boots without virtio-rng and puts `norng` on the command
//! line: then `RANDOM` must fail closed (`UNSUPPORTED`) everywhere.

use alloc::vec;
use alloc::vec::Vec;

use vibe_crypto::aead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, OpeningKey, SealingKey};
use vibe_crypto::cipher::{Aes128, Aes256, ChaCha20, ChaCha20Legacy};
use vibe_crypto::ed25519::{Signature, SigningKey, VerifyingKey};
use vibe_crypto::hash::{Hash, Sha256, Sha384, Sha512};
use vibe_crypto::kdf::HkdfSha256;
use vibe_crypto::mac::{HmacSha256, HmacSha512, Poly1305};
use vibe_crypto::rand::{CryptoRng, Csprng};
use vibe_crypto::x25519::{self, PublicKey, SecretKey};
use vibe_rt::abi::{err, sys as nr, vm};
use vibe_rt::time::{Duration, Instant};
use vibe_rt::vmo::Vmo;
use vibe_rt::{Error, println, random, sysinfo, thread};

use crate::{Test, check, check_eq, raw};

pub static TESTS: &[Test] = &[
    Test {
        name: "crypto::sha2",
        f: sha2,
    },
    Test {
        name: "crypto::hmac_hkdf",
        f: hmac_hkdf,
    },
    Test {
        name: "crypto::chacha20_poly1305",
        f: chacha20_poly1305,
    },
    Test {
        name: "crypto::aes_gcm",
        f: aes_gcm,
    },
    Test {
        name: "crypto::x25519",
        f: x25519_kat,
    },
    Test {
        name: "crypto::ed25519",
        f: ed25519,
    },
    Test {
        name: "crypto::csprng",
        f: csprng,
    },
    Test {
        name: "crypto::random_syscall",
        f: random_syscall,
    },
    Test {
        name: "crypto::stack_residue",
        f: stack_residue,
    },
    Test {
        name: "crypto::erasure_layers",
        f: erasure_layers,
    },
    Test {
        name: "crypto::dit",
        f: dit,
    },
    Test {
        name: "crypto::osrng",
        f: osrng,
    },
    Test {
        name: "crypto::random_bad_pointers",
        f: random_bad_pointers,
    },
    Test {
        name: "crypto::random_threads",
        f: random_threads,
    },
    Test {
        name: "crypto::ecdsa_rsa",
        f: ecdsa_rsa,
    },
    Test {
        name: "bench::crypto",
        f: bench,
    },
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_n<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn sha2() {
    check_eq!(
        Sha256::digest(b"abc").to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    check_eq!(
        Sha384::digest(b"abc").to_vec(),
        hex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        )
    );
    check_eq!(
        Sha512::digest(b"abc").to_vec(),
        hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    // FIPS 180-4: 448-bit message (two blocks with padding), streamed.
    let m = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let mut h = Sha256::new();
    h.update(&m[..20]);
    h.update(&m[20..]);
    check_eq!(
        h.finalize().to_vec(),
        hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
}

fn hmac_hkdf() {
    // RFC 4231 test case 2.
    let data = b"what do ya want for nothing?";
    check_eq!(
        HmacSha256::mac(b"Jefe", data).as_bytes().to_vec(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    check_eq!(
        HmacSha512::mac(b"Jefe", data).as_bytes().to_vec(),
        hex(
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        )
    );
    // RFC 5869 test case 1.
    let k = HkdfSha256::extract(&hex("000102030405060708090a0b0c"), &[0x0b; 22]);
    check_eq!(
        k.prk().to_vec(),
        hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut okm = [0u8; 42];
    k.expand(&hex("f0f1f2f3f4f5f6f7f8f9"), &mut okm).unwrap();
    check_eq!(
        okm.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

fn chacha20_poly1305() {
    // RFC 8439 A.2 #2 (first 32 bytes): plain ChaCha20, counter 1.
    let mut key = [0u8; 32];
    key[31] = 1;
    let mut nonce = [0u8; 12];
    nonce[11] = 2;
    let text = b"Any submission to the IETF intended by the Contributor for publication";
    let mut buf = text[..32].to_vec();
    ChaCha20::new(&key, &nonce, 1)
        .apply_keystream(&mut buf)
        .unwrap();
    check_eq!(
        buf,
        hex("a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec")
    );
    // The 64-bit-counter layout agrees with RFC 8439 A.1 #1 for an all-zero key.
    let mut z = [0u8; 16];
    ChaCha20Legacy::new(&[0; 32], &[0; 8], 0)
        .apply_keystream(&mut z)
        .unwrap();
    check_eq!(z.to_vec(), hex("76b8e0ada0f13d90405d6ae55386bd28"));
    // RFC 8439 2.5.2: Poly1305.
    let pkey = hex_n::<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    check_eq!(
        Poly1305::mac(&pkey, b"Cryptographic Forum Research Group")
            .as_bytes()
            .to_vec(),
        hex("a8061dc1305136c6c22b8baf0c0127a9")
    );
    // RFC 8439 2.8.2: the AEAD.
    let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    let nonce = hex_n::<12>("070000004041424344454647");
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let aead = ChaCha20Poly1305::new(&key);
    let mut buf = pt.to_vec();
    let tag = aead
        .encrypt_in_place_detached(&nonce, &aad, &mut buf)
        .unwrap();
    check_eq!(
        buf,
        hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
        )
    );
    check_eq!(
        tag.as_bytes().to_vec(),
        hex("1ae10b594f09e26a7e902ecbd0600691")
    );
    let mut bad = buf.clone();
    bad[5] ^= 1;
    check!(
        aead.decrypt_in_place_detached(&nonce, &aad, &mut bad, &tag.clone().into_bytes())
            .is_err()
    );
    aead.decrypt_in_place_detached(&nonce, &aad, &mut buf, &tag.into_bytes())
        .unwrap();
    check_eq!(&buf[..], &pt[..]);
}

fn aes_gcm() {
    // FIPS 197 C.1 and C.3.
    let mut b = hex_n::<16>("00112233445566778899aabbccddeeff");
    Aes128::new(&hex_n("000102030405060708090a0b0c0d0e0f")).encrypt_block(&mut b);
    check_eq!(b.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    let mut b = hex_n::<16>("00112233445566778899aabbccddeeff");
    Aes256::new(&hex_n(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ))
    .encrypt_block(&mut b);
    check_eq!(b.to_vec(), hex("8ea2b7ca516745bfeafc49904b496089"));
    // The GCM specification, test case 4 (AES-128) and 16 (AES-256): 60 bytes, 20 of AAD.
    let k = hex_n::<16>("feffe9928665731c6d6a8f9467308308");
    let iv = hex_n::<12>("cafebabefacedbaddecaf888");
    let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt = hex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let g = Aes128Gcm::new(&k);
    let mut buf = pt.clone();
    let tag = g.encrypt_in_place_detached(&iv, &aad, &mut buf).unwrap();
    check_eq!(
        buf,
        hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        )
    );
    check_eq!(
        tag.as_bytes().to_vec(),
        hex("5bc94fbc3221a5db94fae95ae7121a47")
    );
    let mut bad = buf.clone();
    bad[59] ^= 0x80;
    check!(
        g.decrypt_in_place_detached(&iv, &aad, &mut bad, &tag.clone().into_bytes())
            .is_err()
    );
    g.decrypt_in_place_detached(&iv, &aad, &mut buf, &tag.into_bytes())
        .unwrap();
    check_eq!(buf, pt);
    let mut k256 = [0u8; 32];
    k256[..16].copy_from_slice(&k);
    k256[16..].copy_from_slice(&k);
    let mut buf = pt.clone();
    let tag = Aes256Gcm::new(&k256)
        .encrypt_in_place_detached(&iv, &aad, &mut buf)
        .unwrap();
    check_eq!(
        buf,
        hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        )
    );
    check_eq!(
        tag.as_bytes().to_vec(),
        hex("76fc6ece0f4e1768cddf8853bb2d551b")
    );
    // TLS 1.3 record keys: three records out and back in, then a forged one kills the key.
    let iv = [7u8; 12];
    let mut s = SealingKey::new(Aes128Gcm::new(&k), &iv);
    let mut o = OpeningKey::new(Aes128Gcm::new(&k), &iv);
    for n in 0..3usize {
        let mut r = vec![n as u8; 100 + n];
        let t = s.seal_in_place(b"hdr", &mut r).unwrap().into_bytes();
        o.open_in_place(b"hdr", &mut r, &t).unwrap();
        check!(r.iter().all(|&x| x == n as u8));
    }
    let mut r = vec![0u8; 10];
    check!(o.open_in_place(b"hdr", &mut r, &[0; 16]).is_err());
    let t = s.seal_in_place(b"hdr", &mut r).unwrap().into_bytes();
    check!(o.open_in_place(b"hdr", &mut r, &t).is_err());
}

fn x25519_kat() {
    // RFC 7748 section 5.2, first vector, and one ladder iteration.
    check_eq!(
        x25519::x25519_unchecked(
            &hex_n("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            &hex_n("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        )
        .to_vec(),
        hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    );
    check_eq!(
        x25519::x25519_unchecked(&x25519::BASEPOINT, &x25519::BASEPOINT).to_vec(),
        hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
    );
    // Section 6.1: Diffie-Hellman.
    let a = SecretKey::from_bytes(&hex_n(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b = SecretKey::from_bytes(&hex_n(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let k = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    check_eq!(
        a.diffie_hellman(&b.public_key())
            .unwrap()
            .as_bytes()
            .to_vec(),
        k
    );
    check_eq!(
        b.diffie_hellman(&a.public_key())
            .unwrap()
            .as_bytes()
            .to_vec(),
        k
    );
    // A low-order peer gives the all-zero secret, which is refused.
    check!(a.diffie_hellman(&PublicKey([0; 32])).is_err());
}

fn ed25519() {
    // RFC 8032 section 7.1, tests 1-3.
    for (sk, pk, msg, sig) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ] {
        let key = SigningKey::from_seed(&hex_n(sk));
        check_eq!(key.verifying_key().as_bytes().to_vec(), hex(pk));
        let msg = hex(msg);
        let s = key.sign(&msg);
        check_eq!(s.to_bytes().to_vec(), hex(sig));
        let vk = VerifyingKey::from_bytes(&hex_n(pk)).unwrap();
        vk.verify_vartime(&msg, &s).unwrap();
        let mut forged = s.to_bytes();
        forged[40] ^= 1;
        check!(vk.verify_vartime(&msg, &Signature(forged)).is_err());
    }
    // A small-order public key is refused.
    check!(VerifyingKey::from_bytes(&[0; 32]).is_err());
}

fn csprng() {
    // Seed 0 hands out ChaCha20 keystream bytes 32.. of key 0 (RFC 8439 A.1 #1).
    let mut r = Csprng::new(&[0; 32]);
    let mut out = [0u8; 32];
    r.fill(&mut out);
    check_eq!(
        out.to_vec(),
        hex("da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586")
    );
}

/// ECDSA (RFC 6979 A.2.5 / A.2.6 known answers) and RSA-2048 (an OpenSSL-signed PKCS#1 v1.5
/// and PSS signature of the empty message, from `libs/crypto/tests/vectors/oracle/pk.txt`)
/// verification on the target, plus one rejection each.
fn ecdsa_rsa() {
    use vibe_crypto::ecdsa::{p256, p384};
    use vibe_crypto::rsa::{PublicKey, RsaHash};

    let mut pk = vec![4u8];
    pk.extend(hex(
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6\
         7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
    ));
    let k = p256::VerifyingKey::from_sec1_bytes(&pk).unwrap();
    let sig = p256::Signature::from_scalars(
        &hex_n("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"),
        &hex_n("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"),
    )
    .unwrap();
    check!(k.verify_sha256_vartime(b"sample", &sig).is_ok());
    check!(k.verify_sha256_vartime(b"samplf", &sig).is_err());

    let mut pk = vec![4u8];
    pk.extend(hex(
        "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64\
         DEF8F0EA9055866064A254515480BC138015D9B72D7D57244EA8EF9AC0C62189\
         6708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
    ));
    let k = p384::VerifyingKey::from_sec1_bytes(&pk).unwrap();
    let sig = p384::Signature::from_scalars(
        &hex_n(
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
             81A648152E44ACF96E36DD1E80FABE46",
        ),
        &hex_n(
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
             A329C145786E679E7B82C71A38628AC8",
        ),
    )
    .unwrap();
    check!(k.verify_sha384_vartime(b"sample", &sig).is_ok());
    check!(k.verify_sha384_vartime(b"test", &sig).is_err());

    let n = hex(
        "c779565af2d4f7a591fd9d5799eab984f5a095cb2867db5b0afd41136c442493e86e1961073fa5bb\
         f5501ee9a3e72d93d2b35e5f0122a438e1001798a653670dc7760dc4d571fe769d24d8bf73d2d147\
         8044fd90567f86d34521b9bf99f08cd067a650cacb7df29d7862d8777c90d301d55189c0611f78c5\
         3cb4b38e80ac1b7d0c9b800e8bccd89b39deba55dd699cc4d16d735dbe502ad7c3f7b203b53d8653\
         5f8efea562154c4aafd4881de771a030f2b751947ea9218778e4445bae8a2bc562d8fa5435fe59c2\
         23aa0c9f95cf480df0582cfd6f13dd0c3d22ecff9df3f02457a5523fca13812252ce365383fedb9d\
         50c03a8ad55adbedbf7c58f4ef46f9f9",
    );
    let key = PublicKey::from_components(&n, &[1, 0, 1]).unwrap();
    check_eq!(key.bits(), 2048);
    let d = Sha256::digest(b"");
    let mut s = hex(
        "9cda5dda8337777a50f06c63056efd9eb88a35ec7e89776b6b2b2eafc9608e6d7ec4fca131378c14\
         00f29d982a84361ef3cb363be8d86f04b29e4c3acfad2967057e14b515680a20040920a7a27eb9e1\
         9e584582f47129dcc3a44200b4bdf5878ff3a57f130210952a780e3a549e44223882880e1860a9b4\
         5fdcd76e7f880410cb74c628e8dbc695ffa71f76c9d2b65f89b028e393a71d1390696fb617ea7b18\
         ee11fca4eaabdcc0c8dbbaf60f7c5eacfeafa2f2748746d223009ed0bec7bc4f4f26edefb32d1478\
         a3226f00349e8fdbcb3f44d88fb88550c7045a14de726c39a0a06484d604c5fc05af389ed795d4c8\
         c48aace916b5dd8d8a2c8724818cd09b",
    );
    check!(key.verify_pkcs1v15_vartime(RsaHash::Sha256, &d, &s).is_ok());
    s[100] ^= 1;
    check!(
        key.verify_pkcs1v15_vartime(RsaHash::Sha256, &d, &s)
            .is_err()
    );
    let mut s = hex(
        "3d3b5686264b4e4486e9dbd1cc711bc2a087e73b6d54f901e5d3595a1b0543d7f598204a8b360a9e\
         1a022f36f252cf86617367d7f27136256388c71c4fc8aa07064587ac2155b95477209462c83b46aa\
         26681578f6d961e93b51a583319566c6de217ce761ec09db998873c44d7bdd8a5da99eca72d88be9\
         2780feb14fb8f61da786a9d38cbdc6b976e794f4fc0e45b1cdf49141242f2f3dff757b6c7cf841c2\
         7b379142590c455f11e86cd1fa0f54c8dc1ec44fb82232b2c47384bd506cb4881b3da95c602c8085\
         2e519fb9e452f8566e1aeed14d5e7066740efc8b9a49264d175ddaf438360107858bbd11a16ac94a\
         b583160da94205e4edd6982d42f29904",
    );
    check!(key.verify_pss_vartime(RsaHash::Sha256, &d, &s).is_ok());
    check!(
        key.verify_pkcs1v15_vartime(RsaHash::Sha256, &d, &s)
            .is_err()
    );
    s[0] ^= 1;
    check!(key.verify_pss_vartime(RsaHash::Sha256, &d, &s).is_err());
}

/// `norng` on the command line: this machine has no entropy source (`--no-rng`).
fn no_rng() -> bool {
    sysinfo::cmdline().is_ok_and(|c| c.split_whitespace().any(|t| t == "norng"))
}

fn random_syscall() {
    if no_rng() {
        println!("  no entropy source: RANDOM must fail closed");
        let mut b = [0u8; 64];
        check_eq!(random::fill(&mut b).err(), Some(Error::UNSUPPORTED));
        check!(b.iter().all(|&x| x == 0));
        check_eq!(random::fill(&mut []).err(), Some(Error::UNSUPPORTED));
        check!(!random::available());
        check_eq!(random::u64().err(), Some(Error::UNSUPPORTED));
        let mut big = vec![0u8; 100_000];
        check_eq!(random::fill(&mut big).err(), Some(Error::UNSUPPORTED));
        check!(big.iter().all(|&x| x == 0));
        return;
    }
    check!(random::available());
    // Two fills differ.
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    random::fill(&mut a).unwrap();
    random::fill(&mut b).unwrap();
    check!(a != b && a != [0; 32]);
    check!(random::u64().unwrap() != random::u64().unwrap());
    // Odd lengths, each one filled to its last byte (the canary after it untouched).
    for len in [
        1usize, 2, 3, 7, 15, 31, 33, 63, 65, 255, 257, 1023, 1025, 4097,
    ] {
        let mut v = vec![0u8; len + 1];
        v[len] = 0xa5;
        let mut tries = 0;
        // A run of zeros at the end is possible but rare: retry a couple of times.
        loop {
            random::fill(&mut v[..len]).unwrap();
            if v[len - 1] != 0 || tries == 3 {
                break;
            }
            tries += 1;
        }
        check!(v[len - 1] != 0, "len {} ends in zeros", len);
        check_eq!(v[len], 0xa5);
    }
    // Large: 4 MiB in one call; byte values evenly spread (loose bound).
    let mut big = vec![0u8; 4 << 20];
    random::fill(&mut big).unwrap();
    let mut counts = [0u32; 256];
    for x in &big {
        counts[*x as usize] += 1;
    }
    let e = (big.len() / 256) as u32;
    check!(
        counts.iter().all(|&c| c > e - e / 20 && c < e + e / 20),
        "byte histogram off: {:?}",
        &counts[..8]
    );
    // No 16-byte block repeats within it.
    let mut blocks: Vec<&[u8]> = big.chunks(16).collect();
    blocks.sort_unstable();
    check!(blocks.windows(2).all(|w| w[0] != w[1]));
}

/// No secret survives in dead stack after signing, an X25519 agreement, or keying AES-GCM in
/// place and sealing/opening with it, on the target's own code generation (the host test `tests/stack_residue.rs`, here on aarch64-unknown-none).
#[cfg(target_arch = "aarch64")]
fn stack_residue() {
    use vibe_crypto::testing::{copy_dead_stack, paint_stack};
    const REGION: usize = 64 * 1024;
    #[inline(never)]
    fn needles() -> Vec<Vec<u8>> {
        let h = Sha512::digest(&[0x42; 32]);
        let mut hh = Sha512::new();
        hh.update(&h[32..]);
        hh.update(b"probe");
        let rh = hh.finalize();
        let r = vibe_crypto::curve25519::Scalar::from_bytes_mod_order_wide(&rh).to_bytes();
        let mut sb: [u8; 32] = h[..32].try_into().unwrap();
        sb[0] &= 248;
        sb[31] &= 127;
        sb[31] |= 64;
        let s = vibe_crypto::curve25519::Scalar::from_bytes_mod_order(&sb).to_bytes();
        let limb = |b: &[u8; 32]| {
            (u64::from_le_bytes(b[..8].try_into().unwrap()) & ((1 << 52) - 1))
                .to_le_bytes()
                .to_vec()
        };
        let pb = *SecretKey::from_bytes(&[0x29; 32]).public_key().as_bytes();
        let shared = x25519::x25519_unchecked(&[0x17; 32], &pb);
        vec![
            vec![0x42; 16],
            h[..16].to_vec(),
            h[32..48].to_vec(),
            rh[..16].to_vec(),
            r[..16].to_vec(),
            s[..16].to_vec(),
            limb(&r),
            limb(&s),
            vec![0x17; 16],
            shared[..16].to_vec(),
        ]
    }
    #[inline(never)]
    fn sign() -> [u8; 64] {
        SigningKey::from_seed(&[0x42; 32]).sign(b"probe").to_bytes()
    }
    #[inline(never)]
    fn agree(pb: &[u8; 32]) -> [u8; 32] {
        SecretKey::from_bytes(&[0x17; 32])
            .agree(&PublicKey(*pb), |s| Sha256::digest(s))
            .unwrap()
    }
    let needles = needles();
    let pb = *SecretKey::from_bytes(&[0x29; 32]).public_key().as_bytes();
    let mut dead = vec![0u8; REGION];
    let found = |dead: &[u8]| {
        needles
            .iter()
            .filter(|n| dead.windows(n.len()).any(|w| w == &n[..]))
            .count()
    };
    paint_stack::<REGION>(0);
    let sig = sign();
    // SAFETY: the test thread's stack (1 MiB or more) has REGION bytes below this frame.
    unsafe { copy_dead_stack(&mut dead) };
    core::hint::black_box(sig);
    check_eq!(found(&dead), 0);
    paint_stack::<REGION>(0);
    let h = agree(&pb);
    // SAFETY: the test thread's stack (1 MiB or more) has REGION bytes below this frame.
    unsafe { copy_dead_stack(&mut dead) };
    core::hint::black_box(h);
    check_eq!(found(&dead), 0);

    // AES-GCM keyed in place (the way vibe-tls keys its records): no round key, no H.
    const K: [u8; 16] = [
        0x3c, 0xa1, 0x77, 0x05, 0x9e, 0x42, 0xd8, 0x6b, 0x11, 0xf0, 0x2e, 0x93, 0x5a, 0xc7, 0x88,
        0x14,
    ];
    #[inline(never)]
    fn aes_needles() -> Vec<Vec<u8>> {
        use vibe_crypto::testing::{aes_round_key_words, gcm_h_words};
        let w = |v: &[u64]| v.iter().flat_map(|x| x.to_ne_bytes()).collect::<Vec<u8>>();
        let mid = aes_round_key_words(&K, 5);
        let last = aes_round_key_words(&K, 10);
        let h = gcm_h_words(&K);
        vec![
            K.to_vec(),
            w(&mid[..2]),
            w(&mid[4..6]),
            w(&last[2..4]),
            w(&last[6..8]),
            h[0].to_ne_bytes().to_vec(),
            h[1].to_ne_bytes().to_vec(),
        ]
    }
    #[inline(never)]
    fn aes_in_place() -> u8 {
        use vibe_crypto::aead::{Aes128Gcm, OpeningKey, SealingKey};
        let mut s = alloc::boxed::Box::new(SealingKey::new(Aes128Gcm::unkeyed(), &[7; 12]));
        s.set_key(&K).unwrap();
        let mut o = alloc::boxed::Box::new(OpeningKey::new(Aes128Gcm::unkeyed(), &[7; 12]));
        o.set_key(&K).unwrap();
        let mut buf = [0x55u8; 300];
        let t = s.seal_in_place(b"aad", &mut buf).unwrap();
        let tb: [u8; 16] = t.as_bytes().try_into().unwrap();
        o.open_in_place(b"aad", &mut buf, &tb).unwrap();
        buf[0]
    }
    #[inline(never)]
    fn aes_key_only() -> u8 {
        use vibe_crypto::aead::{Aes128Gcm, SealingKey};
        let mut s = alloc::boxed::Box::new(SealingKey::new(Aes128Gcm::unkeyed(), &[7; 12]));
        s.set_key(&K).unwrap();
        s.is_keyed() as u8
    }
    let aes = aes_needles();
    let aes_found = |dead: &[u8]| {
        aes.iter()
            .filter(|n| dead.windows(n.len()).any(|w| w == &n[..]))
            .count()
    };
    for f in [aes_in_place as fn() -> u8, aes_key_only] {
        paint_stack::<REGION>(0);
        let r = f();
        // SAFETY: the test thread's stack (1 MiB or more) has REGION bytes below this frame.
        unsafe { copy_dead_stack(&mut dead) };
        core::hint::black_box(r);
        for (i, n) in aes.iter().enumerate() {
            for (at, w) in dead.windows(n.len()).enumerate() {
                if w == &n[..] {
                    println!("  needle {i} found {} bytes below the frame", REGION - at);
                }
            }
        }
        check_eq!(aes_found(&dead), 0);
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn stack_residue() {
    println!("  stack_residue: skipped (copy_dead_stack is aarch64-only)");
}

/// The erasure layers the residue checks cannot tell apart (each hides the others' removal),
/// counted through the `testing` probes on the target's own code generation: the AES key
/// schedule's temporaries and the GCM tag's pre-image are zero after their erasure, AES-GCM
/// keying scrubs its dead stack, and every seal and open of the AEADs (and the OpenSSH
/// cipher's length decryption) scrubs its own (the
/// host's `libs/crypto/tests/erasure_layers.rs`, same counts). The suite runs one test at a
/// time, so the process-wide counters move only for this one.
fn erasure_layers() {
    use core::sync::atomic::Ordering::Relaxed;
    use vibe_crypto::testing::{ERASURES_CHECKED, ERASURES_MISSED, STACK_SCRUBS};
    let (checked, scrubs, missed) = (
        ERASURES_CHECKED.load(Relaxed),
        STACK_SCRUBS.load(Relaxed),
        ERASURES_MISSED.load(Relaxed),
    );
    let counts = || {
        (
            ERASURES_CHECKED.load(Relaxed) - checked,
            STACK_SCRUBS.load(Relaxed) - scrubs,
        )
    };
    let mut buf = [0x55u8; 100];
    let mut s = alloc::boxed::Box::new(SealingKey::new(Aes128Gcm::unkeyed(), &[7; 12]));
    s.set_key(&[0x3c; 16]).unwrap();
    // Keying: three schedule temporaries, one scrub.
    check_eq!(counts(), (3, 1));
    s.seal_in_place(b"aad", &mut buf).unwrap();
    // Sealing: the tag's pre-image, one record scrub.
    check_eq!(counts(), (4, 2));
    let mut o = alloc::boxed::Box::new(OpeningKey::new(Aes256Gcm::unkeyed(), &[7; 12]));
    o.set_key(&[0x3c; 32]).unwrap();
    check_eq!(counts(), (7, 3));
    // A wrong tag: the tag is still computed and the stack still scrubbed.
    check!(o.open_in_place(b"aad", &mut buf, &[0; 16]).is_err());
    check_eq!(counts(), (8, 4));
    let mut c = alloc::boxed::Box::new(SealingKey::new(ChaCha20Poly1305::unkeyed(), &[7; 12]));
    c.set_key(&[0x3c; 32]).unwrap();
    let t = c.seal_in_place(b"", &mut buf).unwrap();
    check_eq!(counts(), (8, 5));
    let mut d = alloc::boxed::Box::new(OpeningKey::new(ChaCha20Poly1305::unkeyed(), &[7; 12]));
    d.set_key(&[0x3c; 32]).unwrap();
    let tb: [u8; 16] = t.as_bytes().try_into().unwrap();
    d.open_in_place(b"", &mut buf, &tb).unwrap();
    check_eq!(counts(), (8, 6));
    // chacha20-poly1305@openssh.com, keyed in a box: seal, length and open each scrub; seal
    // and open erase the Poly1305 one-time key.
    let mut k = alloc::boxed::Box::new(vibe_crypto::aead::ChaCha20Poly1305OpenSsh::unkeyed());
    k.set_key(&[0x3c; 64]);
    let mut p = [0u8; 4 + 32];
    p[..4].copy_from_slice(&32u32.to_be_bytes());
    let t = k.seal_in_place(0, &mut p).unwrap().into_bytes();
    check_eq!(counts(), (9, 7));
    check_eq!(k.decrypt_length(0, &[p[0], p[1], p[2], p[3]]), Ok(32));
    check_eq!(counts(), (9, 8));
    check!(k.open_in_place(0, &mut p, &t).is_ok());
    check_eq!(counts(), (10, 9));
    check_eq!(ERASURES_MISSED.load(Relaxed) - missed, 0);
}

/// `tests child:dit`: 0 if PSTATE.DIT is set in this (user) thread, 1 if clear. Without
/// FEAT_DIT the read is an undefined instruction and the kernel kills the child.
pub fn dit_child() -> i32 {
    #[cfg(target_arch = "aarch64")]
    {
        let v: u64;
        // SAFETY: reads PSTATE.DIT (MRS s3_3_c4_c2_5, EL0-accessible with FEAT_DIT); no memory.
        unsafe {
            core::arch::asm!("mrs {0}, s3_3_c4_c2_5", out(reg) v, options(nomem, nostack));
        }
        i32::from(v & (1 << 24) == 0)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        2
    }
}

/// User threads run with data-independent timing on every CPU when the CPU has FEAT_DIT
/// (HVF on Apple Silicon; not TCG's cortex-a72), unless booted with `nodit`.
fn dit() {
    let off = sysinfo::cmdline().is_ok_and(|c| c.split_whitespace().any(|t| t == "nodit"));
    for cpu in 0..crate::cpus() {
        let code = crate::child("dit", &[], Vec::new(), Some(cpu))
            .wait()
            .unwrap();
        match code {
            0 => check!(!off, "DIT set although booted with nodit"),
            1 => check!(off, "PSTATE.DIT clear in a user thread on cpu {}", cpu),
            _ => {
                println!(
                    "  no FEAT_DIT on this CPU (exit {}): nothing to check",
                    code
                );
                return;
            }
        }
    }
    println!(
        "  PSTATE.DIT {} in user threads on {} CPUs",
        if off { "clear (nodit)" } else { "set" },
        crate::cpus()
    );
}

/// `tests child:osrng`: makes a key with `OsRng`; exit 0 if that worked.
pub fn osrng_child() -> i32 {
    let k = SigningKey::generate(&mut random::OsRng);
    i32::from(k.verifying_key().as_bytes() == &[0; 32])
}

/// `OsRng` hands out kernel CSPRNG bytes, and stops the program (never weak bytes) when the
/// machine has none.
fn osrng() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    if !no_rng() {
        random::OsRng.fill_bytes(&mut a);
        random::OsRng.fill_bytes(&mut b);
        check!(a != b && a != [0; 32]);
    }
    let code = crate::child("osrng", &[], Vec::new(), None).wait().unwrap();
    let want = if no_rng() {
        vibe_rt::abi::EXIT_PANIC
    } else {
        0
    };
    check_eq!(code, want);
}

fn random_bad_pointers() {
    let expect = if no_rng() {
        err::UNSUPPORTED
    } else {
        err::FAULT
    };
    for (ptr, len) in [
        (0u64, 16u64),
        (8, 1),
        (0x7000_0000_0000, 64),
        (0x7fff_ffff_fff0, 64),      // straddles the end of user space
        (0xffff_0000_0000_0000, 16), // kernel
        (0x1000, u64::MAX),          // length overflow
        (u64::MAX - 7, 16),
    ] {
        let r = raw(nr::RANDOM, [ptr, len, 0, 0, 0, 0]);
        // Range checks come first, so a bad range is FAULT even without entropy, except the
        // ones that only fault when written (unmapped user memory).
        check!(
            r == -err::FAULT || r == -expect,
            "random({:#x}, {}) = {}",
            ptr,
            len,
            r
        );
    }
    // A read-only mapping: FAULT, nothing written (with entropy).
    let v = Vmo::create(4096).unwrap();
    let m = v.map(0, 4096, vm::READ).unwrap();
    let r = raw(nr::RANDOM, [m.addr() as u64, 64, 0, 0, 0, 0]);
    check_eq!(r, -expect);
    // SAFETY: inside our read-only mapping.
    check_eq!(unsafe { m.as_ptr().read_volatile() }, 0);
    // A buffer whose second page is read-only: FAULT after (possibly) filling the first.
    let v = Vmo::create(8192).unwrap();
    let m = v.map(0, 8192, vm::READ | vm::WRITE).unwrap();
    vibe_rt::sys::vm_protect(m.addr() + 4096, 4096, vm::READ).unwrap();
    let r = raw(nr::RANDOM, [m.addr() as u64, 8192, 0, 0, 0, 0]);
    check_eq!(r, -expect);
    // SAFETY: inside our mapping (second page readable).
    check_eq!(unsafe { m.as_ptr().add(4096).read_volatile() }, 0);
    // Zero length at a bad address is fine (nothing to write) when there is entropy.
    let r = raw(nr::RANDOM, [0, 0, 0, 0, 0, 0]);
    check_eq!(r, if no_rng() { -err::UNSUPPORTED } else { 0 });
}

/// Four threads fill concurrently (on SMP, from different CPUs): all output distinct.
fn random_threads() {
    if no_rng() {
        return;
    }
    let hs: Vec<_> = (0..4)
        .map(|_| {
            thread::spawn(|| {
                let mut out = Vec::new();
                for _ in 0..200 {
                    let mut b = [0u8; 32];
                    random::fill(&mut b).unwrap();
                    out.push(b);
                }
                out
            })
        })
        .collect();
    let mut all: Vec<[u8; 32]> = hs
        .into_iter()
        .flat_map(|h| h.unwrap().join().unwrap())
        .collect();
    let n = all.len();
    all.sort_unstable();
    all.dedup();
    check_eq!(all.len(), n);
}

/// Runs `f` for about `ms` milliseconds; returns calls per second.
fn rate(ms: u64, mut f: impl FnMut()) -> u64 {
    let t = Instant::now();
    let d = Duration::from_millis(ms);
    let mut n = 0u64;
    while t.elapsed() < d {
        f();
        n += 1;
    }
    (n as u128 * 1_000_000 / t.elapsed().as_micros().max(1)) as u64
}

fn bench() {
    let mut buf = vec![0x5au8; 16 * 1024];
    let kb = buf.len() as u64;
    let mbs = |per_sec: u64| per_sec * kb / 1_000_000;
    println!(
        "bench crypto sha256: {} MB/s",
        mbs(rate(60, || {
            core::hint::black_box(Sha256::digest(core::hint::black_box(&buf)));
        }))
    );
    println!(
        "bench crypto sha512: {} MB/s",
        mbs(rate(60, || {
            core::hint::black_box(Sha512::digest(core::hint::black_box(&buf)));
        }))
    );
    let aead = ChaCha20Poly1305::new(&[1; 32]);
    println!(
        "bench crypto chacha20-poly1305: {} MB/s",
        mbs(rate(60, || {
            core::hint::black_box(
                aead.encrypt_in_place_detached(&[0; 12], b"", &mut buf)
                    .unwrap(),
            );
        }))
    );
    let g = Aes128Gcm::new(&[1; 16]);
    println!(
        "bench crypto aes-128-gcm: {} MB/s",
        mbs(rate(60, || {
            core::hint::black_box(
                g.encrypt_in_place_detached(&[0; 12], b"", &mut buf)
                    .unwrap(),
            );
        }))
    );
    let k = [7u8; 32];
    println!(
        "bench crypto x25519: {} ops/s",
        rate(80, || {
            core::hint::black_box(x25519::x25519_unchecked(
                core::hint::black_box(&k),
                &x25519::BASEPOINT,
            ));
        })
    );
    let sk = SigningKey::from_seed(&[9; 32]);
    let msg = [0u8; 64];
    let sig = sk.sign(&msg);
    println!(
        "bench crypto ed25519 sign: {} ops/s",
        rate(80, || {
            core::hint::black_box(sk.sign(core::hint::black_box(&msg)));
        })
    );
    println!(
        "bench crypto ed25519 verify: {} ops/s",
        rate(80, || {
            sk.verifying_key().verify_vartime(&msg, &sig).unwrap();
        })
    );
    if random::available() {
        println!(
            "bench crypto random syscall 16 KiB: {} MB/s",
            mbs(rate(60, || random::fill(&mut buf).unwrap()))
        );
    }
}
