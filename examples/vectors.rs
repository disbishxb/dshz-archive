//! Print reference vectors for the Java port tests (run, capture, remove).
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use xxhash_rust::xxh3::xxh3_64;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let inputs: Vec<Vec<u8>> = vec![
        vec![],
        b"a".to_vec(),
        b"abc".to_vec(),
        b"hello dshz\n".to_vec(),
        (0..63).map(|i| i as u8).collect(),
        (0..64).map(|i| i as u8).collect(),
        (0..65).map(|i| i as u8).collect(),
        (0..128).map(|i| i as u8).collect(),
        (0..129).map(|i| i as u8).collect(),
        (0..240).map(|i| i as u8).collect(),
        (0..241).map(|i| i as u8).collect(),
        (0..1024).map(|i| (i % 251) as u8).collect(),
        vec![0x55; 4096],
    ];
    for input in inputs {
        println!("xxh3 len={} hash={:016x}", input.len(), xxh3_64(&input));
    }

    // XChaCha20-Poly1305 vector
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 24];
    let plain = b"The quick brown fox jumps over the lazy dog".to_vec();
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), plain.as_ref())
        .unwrap();
    println!("xchacha key={} nonce={}", hex(&key), hex(&nonce));
    println!("xchacha ct={}", hex(&ct));
    let pt = cipher.decrypt(XNonce::from_slice(&nonce), ct.as_ref()).unwrap();
    assert_eq!(pt, plain);

    // intermediate values for debugging the Java implementation
    let zero32 = vec![0u8; 32];
    let zct = cipher.encrypt(XNonce::from_slice(&nonce), zero32.as_ref()).unwrap();
    println!("xchacha keystream32 ct={}", hex(&zct));
    use generic_array::typenum::U16;
    use generic_array::GenericArray;
    let n16 = GenericArray::<u8, U16>::clone_from_slice(&nonce[..16]);
    let subkey = chacha20::hchacha::<chacha20::cipher::consts::U10>(&chacha20::Key::from_slice(&key), &n16);
    println!("xchacha subkey={}", hex(subkey.as_slice()));

    // Argon2id vector (matches the Java default parameters)
    let salt = [0x33u8; 16];
    let params = Params::new(65536, 3, 1, Some(32)).unwrap();
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a.hash_password_into(b"correct horse battery staple", &salt, &mut out)
        .unwrap();
    println!("argon2 salt={} key={}", hex(&salt), hex(&out));
}
