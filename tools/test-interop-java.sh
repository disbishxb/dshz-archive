#!/usr/bin/env bash
# Cross-validation between the Rust CLI and the pure-Java library.
# Verifies that both sides read and write byte-compatible DSHZ archives.
set -euo pipefail
cd "$(dirname "$0")/.."

JAVA_HOME=${JAVA_HOME:-/usr/lib/jvm/java-17-openjdk-arm64}
GRADLE=${GRADLE:-/root/gradle-9.7.1/bin/gradle}
CARGO_RUST=./target/release/dshz
WORK=${WORK:-/tmp/dshz-interop}

rm -rf "$WORK"
mkdir -p "$WORK/src/sub"

# corpus: text + compressible + incompressible
echo "hello interop" > "$WORK/src/a.txt"
head -c 2000000 /dev/urandom > "$WORK/src/rand.bin"
python3 - "$WORK/src/compress.bin" <<'EOF'
import sys
x = 42
with open(sys.argv[1], "wb") as f:
    for _ in range(3 * 1024 * 1024):
        x = (x * 1103515245 + 12345) & 0xFFFFFFFF
        f.write(bytes([x & 0xFF]))
EOF
echo "nested" > "$WORK/src/sub/b.txt"

# ---- build both sides ----
export JAVA_HOME
(cd java && "$GRADLE" classes -q && "$GRADLE" testClasses -q)
cargo build --release -q

CP="java/build/classes/java/main:java/build/classes/java/test:$(cd java && "$GRADLE" -q printRuntimeClasspath)"
run_java() {
    "$JAVA_HOME/bin/java" -cp "$CP" interop.Main "$@"
}

fail() { echo "FAILED: $1"; exit 1; }

# 1. Rust plain -> Java extract
"$CARGO_RUST" create "$WORK/r.dshz" "$WORK/src" 2>/dev/null
run_java extract "$WORK/r.dshz" - "$WORK/out1"
diff -r "$WORK/src" "$WORK/out1/src" || fail "rust-plain -> java-extract"

# 2. Rust encrypted -> Java extract
"$CARGO_RUST" create -p pw123 "$WORK/re.dshz" "$WORK/src" 2>/dev/null
run_java extract "$WORK/re.dshz" pw123 "$WORK/out2"
diff -r "$WORK/src" "$WORK/out2/src" || fail "rust-encrypted -> java-extract"

# 3. Rust multi-volume -> Java extract
"$CARGO_RUST" create -v 5M "$WORK/rv.dshz" "$WORK/src" 2>/dev/null
run_java extract "$WORK/rv.dshz.001" - "$WORK/out3"
diff -r "$WORK/src" "$WORK/out3/src" || fail "rust-volumes -> java-extract"

# 4. Java plain -> Rust extract
run_java create "$WORK/j.dshz" 0 - "$WORK/src"
"$CARGO_RUST" extract "$WORK/j.dshz" "$WORK/out4" 2>/dev/null
diff -r "$WORK/src" "$WORK/out4/src" || fail "java-plain -> rust-extract"

# 5. Java encrypted -> Rust extract
run_java create "$WORK/je.dshz" 0 pw123 "$WORK/src"
"$CARGO_RUST" extract -p pw123 "$WORK/je.dshz" "$WORK/out5" 2>/dev/null
diff -r "$WORK/src" "$WORK/out5/src" || fail "java-encrypted -> rust-extract"

# 6. Java multi-volume -> Rust extract
run_java create "$WORK/jv.dshz" 5242880 - "$WORK/src"
"$CARGO_RUST" extract "$WORK/jv.dshz.001" "$WORK/out6" 2>/dev/null
diff -r "$WORK/src" "$WORK/out6/src" || fail "java-volumes -> rust-extract"

# 7. listings match (strip Rust's summary line and directory slashes)
"$CARGO_RUST" list "$WORK/r.dshz" 2>/dev/null | sed 's|/$||' | grep -v "entries," | sort > /tmp/dshz-rlist.txt
run_java list "$WORK/r.dshz" - | sort > /tmp/dshz-jlist.txt
diff /tmp/dshz-rlist.txt /tmp/dshz-jlist.txt || fail "listings"

# 8. Java test cmd on Rust archive + Rust test on Java archive
run_java test "$WORK/re.dshz" pw123 > /dev/null || fail "java-test on rust archive"
"$CARGO_RUST" test "$WORK/je.dshz" -p pw123 2>/dev/null || fail "rust-test on java archive"

echo "ALL INTEROP TESTS PASSED"
