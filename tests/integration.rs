//! End-to-end integration tests: roundtrips, encryption, volumes,
//! recovery volumes, recovery record, stream mode, symlinks.

use std::fs;
use std::path::{Path, PathBuf};

use dshz::{create_archive, create_archive_stream, repair, Archive, CreateOptions};

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dshz-test-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Size of the big pseudo-random file in the test tree (12 MiB, so that
/// 5 MiB volume tests really split).
const BIG_LEN: usize = 12 << 20;

fn make_tree(root: &Path) -> u64 {
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::create_dir_all(root.join("empty_dir")).unwrap();
    fs::write(root.join("a.txt"), b"hello dshz\n").unwrap();
    fs::write(root.join("sub/中文文件.txt"), "你好，世界".as_bytes()).unwrap();
    fs::write(root.join("empty.bin"), b"").unwrap();
    let mut big = Vec::with_capacity(BIG_LEN);
    let mut x: u32 = 12345;
    for _ in 0..BIG_LEN / 4 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        big.extend_from_slice(&x.to_le_bytes());
    }
    fs::write(root.join("sub/big.bin"), &big).unwrap();
    big.len() as u64
}

fn cmp_trees(a: &Path, b: &Path) {
    for e in fs::read_dir(a).unwrap() {
        let e = e.unwrap();
        let rel = e.file_name();
        let pa = e.path();
        let pb = b.join(&rel);
        let meta = fs::symlink_metadata(&pa).unwrap();
        if meta.is_dir() {
            assert!(pb.is_dir(), "missing dir {}", pb.display());
            cmp_trees(&pa, &pb);
        } else if meta.file_type().is_symlink() {
            let ta = fs::read_link(&pa).unwrap();
            let tb = fs::read_link(&pb).unwrap();
            assert_eq!(ta, tb, "symlink mismatch at {}", pa.display());
        } else {
            let da = fs::read(&pa).unwrap();
            let db = fs::read(&pb).unwrap();
            assert_eq!(da, db, "content mismatch at {}", pa.display());
        }
    }
}

fn corrupt(path: &Path, offset: u64, len: usize) {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut f = fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf).unwrap();
    for b in buf.iter_mut() {
        *b ^= 0xA5;
    }
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&buf).unwrap();
}

#[test]
fn roundtrip_plain() {
    let t = tmpdir("rt-plain");
    let src = t.join("src");
    make_tree(&src);
    let ar = t.join("a.dshz");
    create_archive(&[src.clone()], &ar, &CreateOptions::default(), &mut |_| {}).unwrap();
    let mut a = Archive::open(&ar, None).unwrap();
    assert_eq!(a.entries.len(), 7); // root dir + 2 dirs + 4 files
    let out = t.join("out");
    a.extract(&out, None, true, &mut |_| {}).unwrap();
    cmp_trees(&src, &out.join("src"));
    let stats = a.test(&mut |_| {}).unwrap();
    assert!(stats.bad_volumes.is_empty());
    assert!(stats.bytes > 0);
}

#[test]
fn roundtrip_store_method() {
    let t = tmpdir("rt-store");
    let src = t.join("src");
    make_tree(&src);
    let ar = t.join("a.dshz");
    let opts = CreateOptions {
        method: dshz::METHOD_STORE,
        ..Default::default()
    };
    create_archive(&[src.clone()], &ar, &opts, &mut |_| {}).unwrap();
    let mut a = Archive::open(&ar, None).unwrap();
    let out = t.join("out");
    a.extract(&out, None, false, &mut |_| {}).unwrap();
    cmp_trees(&src, &out.join("src"));
}

#[test]
fn encrypted_roundtrip_and_wrong_password() {
    let t = tmpdir("rt-enc");
    let src = t.join("src");
    make_tree(&src);
    let ar = t.join("a.dshz");
    let opts = CreateOptions {
        password: Some("s3cret-pw".into()),
        ..Default::default()
    };
    create_archive(&[src.clone()], &ar, &opts, &mut |_| {}).unwrap();

    // wrong password
    assert!(matches!(
        Archive::open(&ar, Some("wrong")),
        Err(dshz::DshzError::BadPassword)
    ));

    // no password: listing locked
    let a0 = Archive::open(&ar, None).unwrap();
    assert!(a0.cd_locked);
    assert!(a0.entries.is_empty());

    // right password
    let mut a = Archive::open(&ar, Some("s3cret-pw")).unwrap();
    assert_eq!(a.entries.len(), 7);
    let out = t.join("out");
    a.extract(&out, None, true, &mut |_| {}).unwrap();
    cmp_trees(&src, &out.join("src"));
    let stats = a.test(&mut |_| {}).unwrap();
    assert!(stats.bad_volumes.is_empty());
}

#[test]
fn encrypted_no_names_encryption() {
    let t = tmpdir("rt-encnonames");
    let src = t.join("src");
    make_tree(&src);
    let ar = t.join("a.dshz");
    let opts = CreateOptions {
        password: Some("pw".into()),
        encrypt_names: false,
        ..Default::default()
    };
    create_archive(&[src.clone()], &ar, &opts, &mut |_| {}).unwrap();
    // names visible without password
    let a = Archive::open(&ar, None).unwrap();
    assert!(!a.cd_locked);
    assert_eq!(a.entries.len(), 7);
    // but extraction needs the password
    let mut a = Archive::open(&ar, None).unwrap();
    let out = t.join("out");
    assert!(matches!(
        a.extract(&out, None, false, &mut |_| {}),
        Err(dshz::DshzError::PasswordRequired)
    ));
}

#[test]
fn volumes_and_recovery_volumes() {
    let t = tmpdir("rt-vol");
    let src = t.join("src");
    let big = make_tree(&src);
    assert!(big > 5 << 20, "test tree must exceed 5 MiB");
    let ar = t.join("a.dshz");
    let opts = CreateOptions {
        volume_size: 5 << 20,
        recovery_vols: 2,
        ..Default::default()
    };
    create_archive(&[src.clone()], &ar, &opts, &mut |_| {}).unwrap();
    let vol1 = t.join("a.dshz.001");
    let vol2 = t.join("a.dshz.002");
    let vol3 = t.join("a.dshz.003");
    assert!(vol1.exists() && vol2.exists() && vol3.exists());
    assert!(t.join("a.rev01").exists() && t.join("a.rev02").exists());

    // roundtrip across volumes
    let mut a = Archive::open(&vol1, None).unwrap();
    let out = t.join("out1");
    a.extract(&out, None, true, &mut |_| {}).unwrap();
    cmp_trees(&src, &out.join("src"));

    // delete a middle volume, repair, verify
    fs::remove_file(&vol2).unwrap();
    let stats = repair(&vol1, &mut |_| {}).unwrap();
    assert_eq!(stats.volumes_rebuilt, 1);
    assert!(vol2.exists());
    let mut a = Archive::open(&vol1, None).unwrap();
    let out = t.join("out2");
    a.extract(&out, None, true, &mut |_| {}).unwrap();
    cmp_trees(&src, &out.join("src"));

    // corrupt a volume beyond recovery-record help, repair from parity
    let len = fs::metadata(&vol3).unwrap().len();
    corrupt(&vol3, 64 + 100_000, 4096);
    let stats = repair(&vol1, &mut |_| {}).unwrap();
    assert_eq!(stats.volumes_rebuilt, 1);
    let mut a = Archive::open(&vol1, None).unwrap();
    let out = t.join("out3");
    a.extract(&out, None, true, &mut |_| {}).unwrap();
    cmp_trees(&src, &out.join("src"));
    let _ = len;
}

#[test]
fn recovery_record_repairs_corruption() {
    let t = tmpdir("rt-rr");
    let src = t.join("src");
    make_tree(&src);
    let ar = t.join("a.dshz");
    let opts = CreateOptions {
        recovery_pct: 5,
        ..Default::default()
    };
    create_archive(&[src.clone()], &ar, &opts, &mut |_| {}).unwrap();

    // corrupt inside the data section (one frame)
    let a0 = Archive::open(&ar, None).unwrap();
    let data_spot = 64 + a0.entries[0].data_offset.min(2_000_000) + 500_000;
    corrupt(&ar, data_spot, 300);
    // corrupt inside the central directory too
    let cd_spot = 64 + a0.footer.cd_offset + 24;
    corrupt(&ar, cd_spot, 100);

    let stats = repair(&ar, &mut |_| {}).unwrap();
    assert!(stats.ecc_used, "recovery record must be used");
    assert!(stats.ecc_bytes_fixed > 0);

    let mut a = Archive::open(&ar, None).unwrap();
    let out = t.join("out");
    a.extract(&out, None, true, &mut |_| {}).unwrap();
    cmp_trees(&src, &out.join("src"));
    let st = a.test(&mut |_| {}).unwrap();
    assert!(st.bad_volumes.is_empty());
}

#[test]
fn stream_mode_roundtrip() {
    let t = tmpdir("rt-stream");
    let src = t.join("src");
    make_tree(&src);
    let mut buf = Vec::new();
    let opts = CreateOptions {
        stream: true,
        ..Default::default()
    };
    create_archive_stream(&mut buf, &[src.clone()], &opts, &mut |_| {}).unwrap();
    let f = t.join("x.tar.dshz");
    fs::write(&f, &buf).unwrap();

    // raw stream (no volume header) must open as well
    let mut ar = Archive::open(&f, None).unwrap();
    assert!(ar.stream_header.stream_mode());
    let mut out = Vec::new();
    ar.extract_stream(&mut out).unwrap();

    // entry order is sorted: a.txt, empty.bin, sub/big.bin, sub/中文文件.txt
    let mut expected = Vec::new();
    expected.extend_from_slice(b"hello dshz\n");
    let mut x: u32 = 12345;
    for _ in 0..BIG_LEN / 4 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        expected.extend_from_slice(&x.to_le_bytes());
    }
    expected.extend_from_slice("你好，世界".as_bytes());
    assert_eq!(out, expected);
}

#[cfg(unix)]
#[test]
fn symlink_roundtrip() {
    use std::os::unix::fs::symlink;
    let t = tmpdir("rt-link");
    let src = t.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("target.txt"), b"target content").unwrap();
    symlink("target.txt", src.join("link.txt")).unwrap();
    let ar = t.join("a.dshz");
    create_archive(&[src.clone()], &ar, &CreateOptions::default(), &mut |_| {}).unwrap();
    let mut a = Archive::open(&ar, None).unwrap();
    let out = t.join("out");
    a.extract(&out, None, false, &mut |_| {}).unwrap();
    let target = fs::read_link(out.join("src/link.txt")).unwrap();
    assert_eq!(target.to_string_lossy(), "target.txt");
    let data = fs::read(out.join("src/target.txt")).unwrap();
    assert_eq!(data, b"target content");
}

#[test]
fn stream_and_volume_options_conflict() {
    let t = tmpdir("rt-conflict");
    let src = t.join("src");
    make_tree(&src);
    let ar = t.join("a.dshz");
    let opts = CreateOptions {
        stream: true,
        recovery_pct: 5,
        ..Default::default()
    };
    assert!(create_archive(&[src.clone()], &ar, &opts, &mut |_| {}).is_err());
}
