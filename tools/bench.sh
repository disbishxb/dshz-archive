#!/usr/bin/env bash
# DSHZ benchmark: compare zip / 7z / tar.zst / dshz on the same corpus.
# Usage: BIN=./target/release/dshz WORK=/tmp/dshz-bench ./tools/bench.sh
set -euo pipefail

BIN=${BIN:-./target/release/dshz}
WORK=${WORK:-/tmp/dshz-bench}
CORPUS=$WORK/corpus
OUT=$WORK/out
RESULT=$WORK/results.tsv

mkdir -p "$WORK" "$OUT"
rm -rf "$OUT"; mkdir -p "$OUT"

# ---- build corpus (only once): text-heavy + code + incompressible ----
if [ ! -f "$CORPUS/.done" ]; then
  rm -rf "$CORPUS"; mkdir -p "$CORPUS/text" "$CORPUS/code" "$CORPUS/bin"
  # realistic text: concatenate system doc/copyright files, repeat to ~24 MB
  python3 - "$CORPUS/text" <<'EOF'
import os, sys
dst = sys.argv[1]
srcs = []
for root in ["/usr/share/doc", "/usr/share/man"]:
    if os.path.isdir(root):
        for dp, _, fns in os.walk(root):
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) < 1_000_000:
                        srcs.append(p)
                except OSError:
                    pass
        break
if not srcs:
    srcs = ["/etc/hostname", "/etc/hosts", "/etc/os-release"]
blob = b""
for p in srcs[:400]:
    try:
        blob += open(p, "rb").read() + b"\n"
    except OSError:
        pass
if not blob:
    blob = (b"The quick brown fox jumps over the lazy dog.\n" * 1000)
target = 24 * 1024 * 1024
with open(os.path.join(dst, "doc.txt"), "wb") as f:
    while f.tell() < target:
        f.write(blob)
print("text corpus: doc.txt")
EOF
  # code: this repository source
  if [ -d .git ]; then git ls-files -z | xargs -0 tar -c -C . | tar -x -C "$CORPUS/code" 2>/dev/null || cp -r src docs "$CORPUS/code"/ 2>/dev/null || true; fi
  # incompressible
  head -c 10M /dev/urandom > "$CORPUS/bin/random.bin"
  touch "$CORPUS/.done"
fi

CORPUS_SIZE=$(du -sb "$CORPUS" | cut -f1)
rm -rf "$WORK/out"; mkdir -p "$WORK/out"

echo "corpus: $(du -sh "$CORPUS" | cut -f1)"
printf "tool\tparams\tarch_size\tcreate_s\tcreate_mibps\textract_s\textract_mibps\n" > "$RESULT"

bench() {
  local tool=$1 params=$2 arch=$3
  local t0 t1 s
  rm -rf "$WORK/out/extract-$tool"; mkdir -p "$WORK/out/extract-$tool"
  t0=$(date +%s.%N)
  case $tool in
    dshz) $BIN create $params "$arch" "$CORPUS" >/dev/null 2>&1 ;;
    zip)  (cd "$CORPUS/.." && zip -rq9 "$arch" corpus) ;;
    zstd-tar) tar -cf - -C "$CORPUS" . | zstd $params > "$arch" ;;
    sevenzip) 7z a -bd -bso0 $params "$arch" "$CORPUS" >/dev/null ;;
  esac
  t1=$(date +%s.%N)
  local c_s=$(echo "$t1 - $t0" | bc)
  local asz=$(stat -c%s "$arch")
  local cps=$(echo "scale=1; $CORPUS_SIZE / 1048576 / $c_s" | bc)

  t0=$(date +%s.%N)
  case $tool in
    dshz) $BIN extract "$arch" "$WORK/out/extract-$tool" >/dev/null 2>&1 ;;
    zip)  (cd "$WORK/out/extract-$tool" && unzip -q "$arch") ;;
    zstd-tar) zstd -dc "$arch" | tar -x -C "$WORK/out/extract-$tool" ;;
    sevenzip) 7z x -bd -bso0 -o"$WORK/out/extract-$tool" "$arch" >/dev/null ;;
  esac
  t1=$(date +%s.%N)
  local x_s=$(echo "$t1 - $t0" | bc)
  local xps=$(echo "scale=1; $CORPUS_SIZE / 1048576 / $x_s" | bc)

  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$tool" "$params" "$asz" "$c_s" "$cps" "$x_s" "$xps" | tee -a "$RESULT"
  rm -f "$arch"
}

# ---- runs (same corpus, fresh archive each time) ----
bench dshz      ""                        "$WORK/dshz.dshz"
bench dshz      "--level 19"              "$WORK/dshz19.dshz"
bench dshz      "--level 19 --block 64M"  "$WORK/dshz19b64.dshz"
bench zstd-tar  "-12"                     "$WORK/a.tar.zst"
bench zstd-tar  "-19"                     "$WORK/b.tar.zst"
bench zip       ""                        "$WORK/c.zip"
bench sevenzip  "-mx=5"                   "$WORK/d.7z"
bench sevenzip  "-mx=9"                   "$WORK/e.7z"

echo "---- results ----"
column -t -s $'\t' "$RESULT"
