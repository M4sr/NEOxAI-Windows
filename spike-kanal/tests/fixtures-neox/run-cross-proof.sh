#!/usr/bin/env bash
# Bukti silang .neox Java (JCE) <-> Rust, dua arah, bisa diulang.
#
#   1. Java menghasilkan fixture -> Rust mendekripsi (cargo test).
#   2. Rust menghasilkan fixture -> Java mendekripsi (NeoxFixture verify).
#
# Prasyarat: javac/java (JDK 17+) dan cargo di PATH.
# Jalankan dari mana saja: bash run-cross-proof.sh
set -euo pipefail

FIXTURE_DIR="$(cd "$(dirname "$0")" && pwd)"
CRATE_DIR="$(cd "$FIXTURE_DIR/../.." && pwd)"
cd "$FIXTURE_DIR"

echo "== Kompilasi NeoxFixture.java =="
javac -encoding UTF-8 NeoxFixture.java

echo "== Java -> fixture =="
java NeoxFixture gen-password          java-password.neox
java NeoxFixture gen-password-nonascii java-password-nonascii.neox
java NeoxFixture gen-session           java-session.neox
java NeoxFixture gen-legacy-sha1       java-legacy-sha1.neox

echo "== Rust -> fixture =="
(cd "$CRATE_DIR" && cargo run --quiet --example neox_fixture_gen)

echo "== Arah 1: Rust mendekripsi fixture Java (cargo test neox) =="
(cd "$CRATE_DIR" && cargo test --quiet neox::)

echo "== Arah 2: Java mendekripsi fixture Rust =="
java NeoxFixture verify-password rust-password.neox ascii
java NeoxFixture verify-password rust-password-nonascii.neox nonascii
java NeoxFixture verify-session  rust-session.neox

echo "== Java juga memeriksa fixture-nya sendiri =="
java NeoxFixture verify-password java-password.neox ascii
java NeoxFixture verify-password java-password-nonascii.neox nonascii
java NeoxFixture verify-session  java-session.neox

echo "CROSS-PROOF PASS"
