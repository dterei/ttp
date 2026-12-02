#!/usr/bin/env bash
#
# Test suite for ttp.  Run it with the bash you want to test, e.g.
#
#   bash test/run-tests.sh
#   /bin/bash test/run-tests.sh     # bash 3.2 on macOS
#
# ttp itself is run with the same bash.  Requires gpg.  Nothing outside
# a temporary directory is touched; gpg runs with its own GNUPGHOME, and
# ttp reads passphrases from a file instead of the terminal.  A few
# tests near the end do use a terminal, one of their own that python3
# gives them (test/terminal.py), where python3 is installed.
#
# If one check about a wrong passphrase fails, with gpg saying that the
# "encrypted message has been manipulated", run the tests again.  A
# wrong passphrase gets past gpg's first check once in 65,536 tries, and
# gpg then reports the file as damaged, as it must.  The tests type a
# wrong passphrase at some forty freshly saved keys, so about one run in
# two thousand meets this.

# The tests share globals such as hash_in and hash_out with ttp.
# shellcheck disable=SC2034,SC2154

export LC_ALL=C
cd "$(dirname "$0")/.." || exit 1
ttp=$PWD/ttp
tests=0
failures=0

fail() {
    failures=$((failures + 1))
    echo "FAIL: $1"
    shift
    for line in "$@"; do
        echo "      $line"
    done
}

# check NAME EXPECTED ACTUAL
check() {
    tests=$((tests + 1))
    if test "$2" != "$3"; then
        fail "$1" "expected: $2" "actual:   $3"
    fi
}

# check_contains NAME NEEDLE HAYSTACK
check_contains() {
    tests=$((tests + 1))
    case "$3" in
        *"$2"*) ;;
        *) fail "$1" "expected to contain: $2" "actual: $3" ;;
    esac
}

# Set the global array "bytes" to the bytes of string $1.
to_bytes() {
    local i c
    bytes=()
    for ((i = 0; i < ${#1}; i++)); do
        printf -v c '%d' "'${1:i:1}"
        bytes+=("$c")
    done
}

# Set "bytes" to $2 copies of byte $1.
repeat_byte() {
    local i
    bytes=()
    for ((i = 0; i < $2; i++)); do
        bytes+=("$1")
    done
}

hex() {
    printf '%02x' "$@"
}

b32chars=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567

tmp=$(mktemp -d "${TMPDIR:-/tmp}/ttp-test.XXXXXX") || exit 1
# The tests put stand-ins of their own for gpg and other programs first
# on PATH, from under this directory, and PATH ends a directory's name
# at a colon.
case $tmp in
    *:*)
        rmdir "$tmp"
        echo "$0: the tests can't run under a directory with a colon in its path ($tmp): set TMPDIR to another" >&2
        exit 1
        ;;
esac
# A GnuPG home for the one test that needs gpg-agent, made when it runs:
# an agent's socket needs a short path, which $tmp may not be.
agenthome=
# And one for an agent that doesn't let gpg ask for the passphrase.
loophome=
cleanup() {
    local home
    GNUPGHOME=$tmp/gnupg gpgconf --kill gpg-agent > /dev/null 2>&1
    for home in "$agenthome" "$loophome"; do
        if test -n "$home"; then
            GNUPGHOME=$home gpgconf --kill gpg-agent > /dev/null 2>&1
            rm -rf "$home"
        fi
    done
    rm -rf "$tmp"
}
trap cleanup EXIT

########################################################################
# Unit tests: source ttp and call its functions directly.

# shellcheck source=/dev/null
source "$ttp"
# The tests run in the C locale, but as on a terminal that takes UTF-8,
# as most do, apart from the ones that try the other kind.
utf8_terminal=1
# For a code and for -v, gpg asks for the passphrase itself unless ttp
# is given -n.  gpg asks on the terminal, where these tests can't
# answer, so they run ttp as with -n, apart from the ones that are
# about gpg asking and about -n itself.
noagent=1

echo "Testing sha1"
hash_in=()
sha1
check "sha1 of empty string" da39a3ee5e6b4b0d3255bfef95601890afd80709 "$(hex "${hash_out[@]}")"
to_bytes abc
hash_in=("${bytes[@]}")
sha1
check "sha1 of abc" a9993e364706816aba3e25717850c26c9cd0d89d "$(hex "${hash_out[@]}")"
to_bytes abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq
hash_in=("${bytes[@]}")
sha1
check "sha1 of 56-byte string" 84983e441c3bd26ebaae4aa1f95129e5e54670f1 "$(hex "${hash_out[@]}")"

echo "Testing sha256 and sha512"
hash_in=()
sha256
check "sha256 of empty string" e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "$(hex "${hash_out[@]}")"
sha512
check "sha512 of empty string" cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e "$(hex "${hash_out[@]}")"
to_bytes abc
hash_in=("${bytes[@]}")
sha256
check "sha256 of abc" ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad "$(hex "${hash_out[@]}")"
sha512
check "sha512 of abc" ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f "$(hex "${hash_out[@]}")"
to_bytes abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq
hash_in=("${bytes[@]}")
sha256
check "sha256 of 56-byte string" 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1 "$(hex "${hash_out[@]}")"

# Compare against the system's hash tools across the padding boundaries
# of both 64-byte (SHA-1, SHA-256) and 128-byte (SHA-512) blocks.
for bits in 1 256 512; do
    if command -v "sha${bits}sum" > /dev/null; then
        tool=("sha${bits}sum")
    elif command -v shasum > /dev/null; then
        tool=(shasum -a "$bits")
    else
        echo "  (no sha${bits}sum or shasum found; skipping comparison)"
        continue
    fi
    for len in 1 54 55 56 57 63 64 65 111 112 113 119 120 127 128 129 200 240; do
        hash_in=()
        escapes=
        for ((i = 0; i < len; i++)); do
            hash_in+=($(( (i * 37 + len) & 255 )))
            escapes+=$(printf '\\%03o' $(( (i * 37 + len) & 255 )))
        done
        # shellcheck disable=SC2059
        printf "$escapes" > "$tmp/blob"
        "sha$bits"
        want=$("${tool[@]}" < "$tmp/blob")
        check "sha$bits of $len bytes matches ${tool[*]}" "${want%% *}" "$(hex "${hash_out[@]}")"
    done
done

echo "Testing hmac sha1 (RFC 2202 test cases)"
repeat_byte 11 20
hmac_key=("${bytes[@]}")
to_bytes "Hi There"
hmac_msg=("${bytes[@]}")
hmac sha1
check "RFC 2202 case 1" b617318655057264e28bc0b6fb378c8ef146be00 "$(hex "${hash_out[@]}")"

to_bytes Jefe
hmac_key=("${bytes[@]}")
to_bytes "what do ya want for nothing?"
hmac_msg=("${bytes[@]}")
hmac sha1
check "RFC 2202 case 2" effcdf6ae5eb2fa2d27416d5f184df9c259a7c79 "$(hex "${hash_out[@]}")"

repeat_byte 170 20
hmac_key=("${bytes[@]}")
repeat_byte 221 50
hmac_msg=("${bytes[@]}")
hmac sha1
check "RFC 2202 case 3" 125d7342b9ac11cd91a39af48aa17b4f63f175d3 "$(hex "${hash_out[@]}")"

repeat_byte 170 80
hmac_key=("${bytes[@]}")
to_bytes "Test Using Larger Than Block-Size Key - Hash Key First"
hmac_msg=("${bytes[@]}")
hmac sha1
check "RFC 2202 case 6 (key longer than a block)" aa4ae5e15272d00e95705637ce8a3b55ed402112 "$(hex "${hash_out[@]}")"

echo "Testing hmac sha256 and sha512 (RFC 4231 test cases)"
for alg in sha256 sha512; do
    repeat_byte 11 20
    hmac_key=("${bytes[@]}")
    to_bytes "Hi There"
    hmac_msg=("${bytes[@]}")
    hmac "$alg"
    case $alg in
        sha256) want=b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7 ;;
        sha512) want=87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854 ;;
    esac
    check "RFC 4231 case 1 ($alg)" "$want" "$(hex "${hash_out[@]}")"

    to_bytes Jefe
    hmac_key=("${bytes[@]}")
    to_bytes "what do ya want for nothing?"
    hmac_msg=("${bytes[@]}")
    hmac "$alg"
    case $alg in
        sha256) want=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843 ;;
        sha512) want=164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737 ;;
    esac
    check "RFC 4231 case 2 ($alg)" "$want" "$(hex "${hash_out[@]}")"

    repeat_byte 170 20
    hmac_key=("${bytes[@]}")
    repeat_byte 221 50
    hmac_msg=("${bytes[@]}")
    hmac "$alg"
    case $alg in
        sha256) want=773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe ;;
        sha512) want=fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb ;;
    esac
    check "RFC 4231 case 3 ($alg)" "$want" "$(hex "${hash_out[@]}")"

    # A key longer than even SHA-512's 128-byte block.
    repeat_byte 170 131
    hmac_key=("${bytes[@]}")
    to_bytes "Test Using Larger Than Block-Size Key - Hash Key First"
    hmac_msg=("${bytes[@]}")
    hmac "$alg"
    case $alg in
        sha256) want=60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54 ;;
        sha512) want=80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598 ;;
    esac
    check "RFC 4231 case 6 ($alg, key longer than a block)" "$want" "$(hex "${hash_out[@]}")"
done

echo "Testing totp"
# The RFC 4226 and RFC 6238 test key, "12345678901234567890", in base32.
key=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ

# RFC 6238 appendix B (SHA1, 8 digits).
for vector in 59:94287082 1111111109:07081804 1111111111:14050471 \
              1234567890:89005924 2000000000:69279037 20000000000:65353130; do
    time=${vector%%:*}
    check "RFC 6238 at time $time" "${vector#*:}" \
        "$(echo "otpauth://totp/test?secret=$key&digits=8" | totp "$time")"
done

# RFC 6238 appendix B with SHA-256 and SHA-512, whose test keys are the
# same digits repeated to 32 and 64 bytes.
key256=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA
key512=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA
for vector in 59:46119246 1111111109:68084774 1111111111:67062674 1234567890:91819424 2000000000:90698825 20000000000:77737706; do
    time=${vector%%:*}
    check "RFC 6238 SHA256 at time $time" "${vector#*:}" \
        "$(echo "otpauth://totp/test?secret=$key256&digits=8&algorithm=SHA256" | totp "$time")"
done
for vector in 59:90693936 1111111109:25091201 1111111111:99943326 1234567890:93441116 2000000000:38618901 20000000000:47863826; do
    time=${vector%%:*}
    check "RFC 6238 SHA512 at time $time" "${vector#*:}" \
        "$(echo "otpauth://totp/test?secret=$key512&digits=8&algorithm=SHA512" | totp "$time")"
done

# RFC 4226 appendix D (6 digits); counter c is time c * 30.
counter=0
for want in 755224 287082 359152 969429 338314 254676 287922 162583 399871 520489; do
    check "RFC 4226 counter $counter" "$want" "$(echo "$key" | totp $((counter * 30)))"
    counter=$((counter + 1))
done

check "lowercase key" 287082 "$(echo "$key" | tr '[:upper:]' '[:lower:]' | totp 30)"
check "key with spaces and tabs" 287082 "$(printf 'GEZD GNBV\tGY3T QOJQ GEZDGNBVGY3TQOJQ\n' | totp 30)"
check "padded key" "$(echo MZXW6 | totp 30)" "$(echo 'MZXW6===' | totp 30)"
check "URI with secret first" 287082 "$(echo "otpauth://totp/a:b?secret=$key&issuer=a" | totp 30)"
check "URI with secret last" 287082 "$(echo "otpauth://totp/a:b?issuer=a&secret=$key" | totp 30)"
check "URI with SHA1 algorithm" 287082 "$(echo "otpauth://totp/a?secret=$key&algorithm=SHA1" | totp 30)"
check "URI with 60 second period" 359152 "$(echo "otpauth://totp/a?secret=$key&period=60" | totp 120)"
check "URI with a key line and no newline" 287082 "$(printf '%s' "$key" | totp 30)"

# expiry KEY TIME: print what totp says on stderr for KEY at TIME, with
# the expiry warning on.
expiry() {
    { printf '%s\n' "$1" | warn_expiry=1 totp "$2" > /dev/null; } 2>&1
}
check "expiry: no warning with 6 seconds left" "" "$(expiry "$key" 54)"
check_contains "expiry: warns with 5 seconds left" "this code expires in 5s" "$(expiry "$key" 55)"
check_contains "expiry: warns with 1 second left" "this code expires in 1s" "$(expiry "$key" 59)"
check "expiry: no warning at the start of a period" "" "$(expiry "$key" 60)"
check_contains "expiry: 60 second period, 5 seconds left" "this code expires in 5s" \
    "$(expiry "otpauth://totp/a?secret=$key&period=60" 115)"
# 35 seconds left, where a 30 second period would have 5.
check "expiry: 60 second period, 35 seconds left" "" \
    "$(expiry "otpauth://totp/a?secret=$key&period=60" 85)"
check "expiry: no warning unless asked" "" "$({ printf '%s\n' "$key" | totp 59 > /dev/null; } 2>&1)"
check "expiry: the code is unchanged" 287082 "$(printf '%s\n' "$key" | warn_expiry=1 totp 59 2> /dev/null)"
# The code is printed before the warning: where the warning can't be
# written, that is no failure.  ttp gives no code when totp fails.
# So it is with stderr closed, and with a stderr that isn't open for
# writing: which is what totp finds when ttp was started with stderr
# closed, as bash has by then opened the script, or a pipe, under that
# number.
#
# And nothing of the warning follows the code on stdout.  With bash 3.2
# on macOS it would, were the warning not written in a subshell, as
# the note about -n is.  Only a run on macOS shows that.
out=$( { printf '%s\n' "$key" | warn_expiry=1 totp 59 2>&-; } 2> /dev/null)
check "expiry: with stderr closed, the code all the same, and no failure" "287082 0" "$out $?"
out=$(printf '%s\n' "$key" | warn_expiry=1 totp 59 2< /dev/null)
check "expiry: with a stderr that isn't open for writing, the code alone, and no failure" "287082 0" "$out $?"

# expect_error NAME MESSAGE INPUT
expect_error() {
    local out rc
    out=$(printf '%s' "$3" | totp 30 2>&1)
    rc=$?
    check "$1: exit status" 1 "$rc"
    check_contains "$1: message" "$2" "$out"
}
expect_error "empty input" "aborted" ""
expect_error "invalid character" "bad key" $'ABC!EFGH\n'
expect_error "invalid length" "bad key" $'A\n'
expect_error "URI without secret" "bad key" $'otpauth://totp/a?issuer=a\n'
expect_error "URI without query" "bad key" $'otpauth://totp/a\n'
expect_error "HOTP URI" "bad key" "otpauth://hotp/a?secret=$key&counter=1"$'\n'
expect_error "MD5 URI" "unsupported algorithm" "otpauth://totp/a?secret=$key&algorithm=MD5"$'\n'
expect_error "zero digits" "unsupported number of digits" "otpauth://totp/a?secret=$key&digits=0"$'\n'
expect_error "11 digits" "unsupported number of digits" "otpauth://totp/a?secret=$key&digits=11"$'\n'
expect_error "zero period" "unsupported period" "otpauth://totp/a?secret=$key&period=0"$'\n'
expect_error "non-numeric period" "unsupported period" "otpauth://totp/a?secret=$key&period=x"$'\n'

# Bash arithmetic evaluates command substitutions in array subscripts,
# so make sure URI parameters never reach it unchecked.
for param in digits period; do
    rm -f "$tmp/pwned"
    expect_error "code in $param" "unsupported" \
        "otpauth://totp/a?secret=$key&$param=a[\$(touch $tmp/pwned)]"$'\n'
    check "code in $param is not run" no "$(test -e "$tmp/pwned" && echo yes || echo no)"
done

# An empty key would give codes that anyone can work out.
expect_error "empty key" "bad key" $'\n'
expect_error "key of only blanks and padding" "bad key" $' =\t==\n'
expect_error "URI with an empty secret" "bad key" $'otpauth://totp/a?secret=\n'

# What totp repeats from a URI can't act on the terminal.
esc=$'\033'
for param in algorithm digits period; do
    out=$(printf '%s\n' "otpauth://totp/a?secret=$key&$param=${esc}[2JX" | totp 30 2>&1)
    check_contains "control characters in a bad $param are not repeated" ": ?[2JX" "$out"
done

# Nor can what it repeats be made into control characters by an echo
# set, in the environment, to act on backslashes.  (BASHOPTS came with
# bash 4.1, and is given with env because bash won't assign to it.)
for param in algorithm digits period; do
    # shellcheck disable=SC2016
    out=$(printf '%s\n' "otpauth://totp/a?secret=$key&$param="'\033[2JX\c' \
        | env BASHOPTS=xpg_echo "$BASH" -c 'source "$1"; totp 30' ttp "$ttp" 2>&1)
    check_contains "backslashes in a bad $param are printed as they are" ': \033[2JX\c' "$out"
done

# The time is checked like the rest: it must be a number.
rm -f "$tmp/pwned"
out=$(echo "$key" | totp "a[\$(touch $tmp/pwned)]" 2>&1)
check "a time that isn't a number: exit status" 1 "$?"
check_contains "a time that isn't a number: message" "can't read the clock" "$out"
check "a time that isn't a number: nothing is run" no "$(test -e "$tmp/pwned" && echo yes || echo no)"
# Before bash 5, EPOCHSECONDS is a variable like any other, and one in
# the environment must not be taken for the time.
before=$(echo "$key" | totp)
# shellcheck disable=SC2016
out=$(echo "$key" | EPOCHSECONDS=59 "$BASH" -c 'source "$1"; totp' ttp "$ttp")
after=$(echo "$key" | totp)
check "EPOCHSECONDS in the environment is not taken for the time" yes \
    "$(test "$out" = "$before" -o "$out" = "$after" && echo yes || echo "no ($out)")"

echo "Testing qr_uris and gk (choosing a QR code from zbarimg output)"
qr_a="otpauth://totp/A:alice?secret=$key&issuer=A"
qr_b="otpauth://totp/B:bob?secret=MZXW6YTBOI&issuer=B"
qr_lines=$(printf 'QR-Code:https://example.com\nQR-Code:%s\nQR-Code:%s\n' "$qr_a" "$qr_b")

# choose ANSWERS: run gk on $qr_lines, answering its questions with
# ANSWERS (with \n escapes), setting $chosen and $prompts.
choose() {
    printf '%b' "$1" > "$tmp/answers"
    chosen=$(qr_uris <<< "$qr_lines" | gk 2> "$tmp/prompts" 3< "$tmp/answers")
    prompts=$(cat "$tmp/prompts")
}
choose '\n'
check "gk: empty answer picks the first code" "$qr_a" "$chosen"
check "gk: asks only about TOTP codes" "Use A:alice? (y) " "$prompts"
choose 'y\n'
check "gk: y picks the first code" "$qr_a" "$chosen"
choose 'yes\n'
check "gk: yes picks the first code" "$qr_a" "$chosen"
choose 'n\ny\n'
check "gk: n then y picks the second code" "$qr_b" "$chosen"
check "gk: asks about each code in turn" "Use A:alice? (y) Use B:bob? (y) " "$prompts"
choose 'n\nn\n'
check "gk: declining every code picks none" "" "$chosen"
for yes in Y Yes YES; do
    choose "$yes\n"
    check "gk: $yes picks the first code" "$qr_a" "$chosen"
done
choose ''
check "gk: the end of the answers picks none" "" "$chosen"
choose 'N\ny'
check "gk: a last answer with no newline counts" "$qr_b" "$chosen"
# The label is shown as -C shows it: decoded, and unable to act on the
# terminal.
saved_lines=$qr_lines
qr_lines="QR-Code:otpauth://totp/Big%20Co:al%1B%5B2Jice?secret=$key"
choose 'n\n'
check "gk: shows the label decoded, without its control characters" "Use Big Co:al?[2Jice? (y) " "$prompts"
qr_lines=$saved_lines

echo "Testing Google Authenticator export decoding"
check "base32_encode of the RFC key" "$key" "$(base32_encode 49 50 51 52 53 54 55 56 57 48 49 50 51 52 53 54 55 56 57 48)"
check "base32_encode of foo" MZXW6 "$(base32_encode 102 111 111)"
check "base32_encode of nothing" "" "$(base32_encode)"
check "base32_encode of 00 ff 10" AD7RA "$(base32_encode 0 255 16)"
to_bytes "Zo"
check "uri_encode of UTF-8, space and &" "Zo%C3%AB%20%26%20co" "$(uri_encode "${bytes[@]}" 195 171 32 38 32 99 111)"
to_bytes "a-._~:@Z9"
check "uri_encode keeps unreserved characters" "a-._~:@Z9" "$(uri_encode "${bytes[@]}")"

# Exports built independently, by hand-encoding the protobuf in Python:
# two holds alice (Example, SHA1, 6 digits) and bob (no issuer, 8
# digits); mixed holds an HOTP key, a SHA256 key, a name that already
# starts with its issuer, and a non-ASCII name with a space and "&".
export_two='otpauth-migration://offline?data=CjgKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhFhbGljZUBleGFtcGxlLmNvbRoHRXhhbXBsZSABKAEwAgoTCgZmb29iYXISA2JvYiAAKAIwAhABGAEgACiVmu86'
export_two_raw='otpauth-migration://offline?data=CjgKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhFhbGljZUBleGFtcGxlLmNvbRoHRXhhbXBsZSABKAEwAgoTCgZmb29iYXISA2JvYiAAKAIwAhABGAEgACiVmu86'
export_mixed='otpauth-migration://offline?data=Ch0KCmhvdHBzZWNyZXQSB2NvdW50ZXIgASgBMAE4BQonCgpzaGFzZWNyZXQhEgtzaGEyNTYgdXNlchoGQmlnIENvIAIoATACCikKCUV4YW1wbGU6eBINRXhhbXBsZTpjYXJvbBoHRXhhbXBsZSABKAEwAgoWCgMA%2FxASCVpvw6sgJiBjbyABKAEwAhABGAEgACiVmu86'
uri_alice="otpauth://totp/Example:alice@example.com?secret=$key&issuer=Example"
uri_bob="otpauth://totp/bob?secret=MZXW6YTBOI&digits=8"
check "export with two keys" "$uri_alice"$'\n'"$uri_bob" "$(migration_uris "$export_two")"
check "export without URI encoding" "$uri_alice"$'\n'"$uri_bob" "$(migration_uris "$export_two_raw")"
out=$(migration_uris "$export_mixed" 2> "$tmp/stderr")
check "export with mixed keys" \
    "otpauth://totp/Big%20Co:sha256%20user?secret=ONUGC43FMNZGK5BB&issuer=Big%20Co&algorithm=SHA256
otpauth://totp/Example:carol?secret=IV4GC3LQNRSTU6A&issuer=Example
otpauth://totp/Zo%C3%AB%20%26%20co?secret=AD7RA" "$out"
check_contains "export with an HOTP key: skipped" "skipping counter: counter-based (HOTP)" "$(cat "$tmp/stderr")"
check "SHA256 key from an export" 848978 "$(printf '%s\n' "$out" | sed -n 1p | totp 30)"
check "8-digit key from an export" 8 "$(echo "$uri_bob" | totp 30 | tr -d '\n' | wc -c | tr -d ' ')"

# expect_bad_export NAME URI
expect_bad_export() {
    local out rc
    out=$(migration_uris "$2" 2>&1)
    rc=$?
    check "$1: exit status" 1 "$rc"
    check_contains "$1: message" "bad Google Authenticator export" "$out"
}
expect_bad_export "export with invalid base64" "otpauth-migration://offline?data=ab!d"
expect_bad_export "truncated export" "${export_two_raw:0:60}"
expect_bad_export "export with a bad wire type" "otpauth-migration://offline?data=Dw"
check "export with nothing in it" "0:" "$(migration_uris "otpauth-migration://offline?data=" 2>&1; echo "$?:")"
check "export with no keys in it" "0:" \
    "$(migration_uris "otpauth-migration://offline?data=EAEYASAA" 2>&1; echo "$?:")"
check "qr_uris expands exports among other codes" \
    "otpauth://totp/A?secret=$key"$'\n'"$uri_alice"$'\n'"$uri_bob" \
    "$(printf 'QR-Code:https://example.com\nQR-Code:otpauth://totp/A?secret=%s\nQR-Code:%s\n' "$key" "$export_two" | qr_uris)"
check "qr_uris: Windows line endings, and a last line with no newline" \
    "otpauth://totp/A?secret=$key"$'\n'"otpauth://totp/B?secret=$key" \
    "$(printf 'otpauth://totp/A?secret=%s\r\notpauth://totp/B?secret=%s' "$key" "$key" | qr_uris)"
printf 'QR-Code:%s\nQR-Code:otpauth://totp/A?secret=%s\n' "${export_two_raw:0:120}" "$key" \
    | qr_uris > "$tmp/stdout" 2> /dev/null
check "qr_uris: fails when an export can't be read" 1 "$?"
check "qr_uris: after doing the other lines" "otpauth://totp/A?secret=$key" "$(cat "$tmp/stdout")"

# An export that was cut short gives no keys at all, not the ones that
# came before the cut: here that would be alice's.
check "truncated export: no keys from the part that can be read" "" \
    "$(migration_uris "${export_two_raw:0:120}" 2> /dev/null)"
# Cut just after a key, what is left can be read, as a smaller export.
# But Google Authenticator ends an export by saying how many parts it
# has, and these don't: the first stops after alice, the second after
# bob, the third after the version number that follows the keys.  An
# export that was typed or pasted at the terminal, which cuts a long
# line short, is refused for that.
for cut in "after its first key:${export_two_raw:0:111}" "after its last key:${export_two_raw:0:139}" \
        "before its part count:${export_two_raw:0:141}"; do
    out=$(export_typed=1 migration_uris "${cut#*:}" 2>&1)
    check "typed export cut ${cut%%:*}: exit status" 1 "$?"
    check "typed export cut ${cut%%:*}: only the message" \
        "$prog: bad Google Authenticator export: its end is missing" "$out"
done
# With the part count there, all the keys came before it.
check "typed export cut after its part count: whole" "$uri_alice"$'\n'"$uri_bob" \
    "$(export_typed=1 migration_uris "${export_two_raw:0:144}" 2>&1)"
check "typed export, empty: its end is missing too" 1 \
    "$(export_typed=1 migration_uris "otpauth-migration://offline?data=" > /dev/null 2>&1; echo $?)"
# One from a QR code, a pipe or a file is all there is of it, and
# another program may have written it with no such end: it is taken,
# and "ttp -C" says what it lacks.
out=$(export_parts=1 migration_uris "${export_two_raw:0:111}" 2> "$tmp/stderr")
check "export with no part count, not typed: its keys" "0 $uri_alice" "$? $out"
check "export with no part count, not typed: -C says so" \
    "$prog: an export doesn't say how many parts it has, as Google Authenticator's do: check that all its keys are here" \
    "$(cat "$tmp/stderr")"
check "export with no part count, not typed: not said unless asked" "$uri_alice" \
    "$(migration_uris "${export_two_raw:0:111}" 2>&1)"
check "export_typed set but empty is not typed" "$uri_alice" \
    "$(export_typed='' migration_uris "${export_two_raw:0:111}" 2>&1)"

check "uri_encode of a name that looks like an option of echo" "-n" "$(uri_encode 45 110)"
check "export with an account named like an option of echo" \
    "otpauth://totp/Bank:-n?secret=$key&issuer=Bank" \
    "$(migration_uris 'otpauth-migration://offline?data=CiYKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEgItbhoEQmFuayABKAEwAhABGAEgAA%3D%3D')"
string_bytes $'a\t~\200\377%'
check "string_bytes" "97 9 126 128 255 37" "${bytes[*]}"
string_bytes ""
check "string_bytes of nothing" "" "${bytes[*]}"

# A large export is split over several QR codes, each saying which part
# it is.  This one is part 1 of 3, and holds alice.
export_part1='otpauth-migration://offline?data=CjgKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhFhbGljZUBleGFtcGxlLmNvbRoHRXhhbXBsZSABKAEwAhABGAMgACjAxAc%3D'
out=$(export_parts=1 migration_uris "$export_part1" 2> "$tmp/stderr")
check "part of an export: its keys" "$uri_alice" "$out"
check_contains "part of an export: says which part it is" \
    "this is part 1 of an export in 3 parts: import the other parts too" "$(cat "$tmp/stderr")"
check "part of an export: not said unless asked" "" "$(migration_uris "$export_part1" 2>&1 > /dev/null)"
check "whole export: nothing said about parts" "" "$(export_parts=1 migration_uris "$export_two" 2>&1 > /dev/null)"

# A length in an export is a 64-bit number, so it can be negative, or
# larger than the export.  ttp once followed a negative one backwards,
# for ever, so these run with a time limit that keeps a return of that
# from hanging the tests.
# limited COMMAND...: run COMMAND, setting $out and $rc, for at most 20
# seconds.  The time is kept by a second job, so that this shell can
# wait for COMMAND from the start.  (To look every so often whether it
# had ended, and ask "wait" for its status afterwards, went wrong with
# bash before 4.3: once another command has finished after a job did,
# that bash answers with the status of the first child it ever had
# with the same process ID, where those have come round again.)  The
# second job is told by a file that it isn't needed any more, not by a
# signal: with bash 5.1 and later, a job that gets one before it has
# done anything runs the EXIT trap of this script first, which takes
# $tmp away.
limited() {
    local pid timer i
    rm -f "$tmp/limited-done"
    "$@" > "$tmp/limited" 2>&1 &
    pid=$!
    (
        for ((i = 0; i < 200; i++)); do
            sleep 0.1 2> /dev/null || sleep 1
            test -e "$tmp/limited-done" && exit
        done
        kill "$pid"
    ) > /dev/null 2>&1 &
    timer=$!
    wait "$pid" 2> /dev/null
    rc=$?
    : > "$tmp/limited-done"
    wait "$timer" 2> /dev/null
    out=$(cat "$tmp/limited")
}
for bad in \
        "a negative length:EvX%2F%2F%2F%2F%2F%2F%2F%2F%2F%2FwE%3D" \
        "a negative length inside an account:Cgt69f%2F%2F%2F%2F%2F%2F%2F%2F%2F%2FAQ%3D%3D" \
        "a negative length for a key:CgsK9f%2F%2F%2F%2F%2F%2F%2F%2F%2F%2FAQ%3D%3D" \
        "a negative length for an account:Cvv%2F%2F%2F%2F%2F%2F%2F%2F%2F%2FwE%3D" \
        "a length of 2^63-1:Ev%2F%2F%2F%2F%2F%2F%2F%2F%2F%2Ffw%3D%3D" \
        "a length that leads back to an account:Ch8KFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEgFBIAEoATACGtT%2F%2F%2F%2F%2F%2F%2F%2F%2F%2FwE%3D"; do
    limited migration_uris "otpauth-migration://offline?data=${bad#*:}"
    check "export with ${bad%%:*}: exit status" 1 "$rc"
    check "export with ${bad%%:*}: only the message" "$prog: bad Google Authenticator export" "$out"
done

echo "Testing the names ttp -C suggests"
check "uri_decode of UTF-8, space and &" "Zoë & co" "$(uri_decode 'Zo%C3%AB%20%26%20co')"
check "uri_decode leaves backslashes and a stray % alone" 'a\nbA\x' "$(uri_decode 'a\nb%41%')"
for pair in "Big Co:big-co" "GitHub:github" "--.x-:x" "a/b:a-b" "Zoë & co:zoë-co" \
        "it's  (work):it-s-work" "A.B+C_d:a.b+c_d" "alice@example.com:alice@example.com"; do
    check "name_from '${pair%:*}'" "${pair##*:}" "$(name_from "${pair%:*}")"
done
uri_names "$uri_alice"
check "uri_names: label" "Example:alice@example.com" "$label"
check "uri_names: issuer" "Example" "$issuer"
check "uri_names: account" "alice@example.com" "$account"
uri_names "otpauth://totp/Big%20Co:%20me?secret=$key"
check "uri_names: issuer from the label" "Big Co" "$issuer"
check "uri_names: account without the space" "me" "$account"
uri_names "otpauth://totp/bob?secret=$key"
check "uri_names: no issuer" ":bob" "$issuer:$account"
# %00 is a null byte, which bash can't keep, and newer ones warn about.
out=$(uri_names "otpauth://totp/Git%00Hub:al%00ice?secret=$key&issuer=Git%00Hub" 2>&1; echo "$label|$issuer")
check "uri_names: a null byte is left out, without a word" "GitHub:alice|GitHub" "$out"
mkdir -p "$tmp/nokeys"
issuer=GitHub account=me
names=()
check "suggest_name: the issuer" github "$(keydir=$tmp/nokeys suggest_name)"
names=(github)
check "suggest_name: issuer taken, adds the account" github-me "$(keydir=$tmp/nokeys suggest_name)"
names=(github github-me github-2)
check "suggest_name: then a number" github-3 "$(keydir=$tmp/nokeys suggest_name)"
touch "$tmp/nokeys/bob.gpg"
issuer='' account=bob names=()
check "suggest_name: a stored key's name is taken" bob-2 "$(keydir=$tmp/nokeys suggest_name)"
issuer='' account='...' names=()
check "suggest_name: nothing usable in the label" key "$(keydir=$tmp/nokeys suggest_name)"

# Text from a QR code or a URI is shown with "?" for anything that could
# act on the terminal or change the order the line is shown in.
check "printable: plain text and UTF-8 are kept" "Zoë & co → 5€…" "$(printable "Zoë & co → 5€…")"
check "printable: control characters" "a?b?c?d?e?" "$(printable $'a\033b\rc\nd\177e\001')"
check "printable: C1 controls in UTF-8" "a?31m?b" "$(printable $'a\302\23331m\302\200b')"
check "printable: line separators and direction overrides" "a??b?" \
    "$(printable $'a\342\200\250\342\200\256b\342\200\252')"
check "printable: direction isolates" "?a?" "$(printable $'\342\201\246a\342\201\251')"
check "printable: zero-width characters and direction marks" "a?b?c?d?e?f?g?" \
    "$(printable $'a\342\200\213b\342\200\215c\342\200\217d\342\201\240e\342\201\244f\357\273\277g\330\234')"
check "printable: the characters for formatting after the word joiner" "a?b?c?d?e" \
    "$(printable $'a\342\201\240b\342\201\245c\342\201\252d\342\201\257e')"
# Every character of the three ranges, U+200B to U+200F, U+2028 to
# U+202E and U+2060 to U+206F, one by one.
out=
for last in 213 214 215 216 217 250 251 252 253 254 255 256; do
    # shellcheck disable=SC2059
    out+=$(printable "$(printf "\\342\\200\\$last")")
done
for last in 240 241 242 243 244 245 246 247 250 251 252 253 254 255 256 257; do
    # shellcheck disable=SC2059
    out+=$(printable "$(printf "\\342\\201\\$last")")
done
check "printable: each character of those ranges" "????????????????????????????" "$out"
check "printable: the characters next to those are kept" \
    $'\302\240\342\200\247\342\200\257\342\201\237\342\201\260\342\200\212\342\200\220\330\233\357\273\276' \
    "$(printable $'\302\240\342\200\247\342\200\257\342\201\237\342\201\260\342\200\212\342\200\220\330\233\357\273\276')"
# A terminal that doesn't take UTF-8 acts on bytes 0x80 to 0x9f wherever
# they are: 0x9b there is what ESC [ is anywhere.  On one that does take
# it, they are parts of characters, such as the second byte of a sharp s.
check "printable: on a terminal that doesn't take UTF-8, no byte from 0x80 to 0x9f" \
    $'a?31m Stra?e ?\240\377' "$(utf8_terminal='' printable $'a\23331m Stra\303\237e \205\240\377')"
# There a UTF-8 character with such a byte in it goes whole, as one "?",
# and one without is kept, as is a letter of an older encoding.
check "printable: on a terminal that doesn't take UTF-8, a whole character for one ?" \
    $'Zo\303\253 \320\257\320\275\320\264\320\265\320\272? ?? \351 \360??' \
    "$(utf8_terminal='' printable $'Zo\303\253 \320\257\320\275\320\264\320\265\320\272\321\201 \351\212\200\350\241\214 \351 \360\237\230')"
# 0x80 is the first of those bytes; a capital A with a grave accent ends
# in it.
check "printable: on a terminal that doesn't take UTF-8, a character with 0x80 in it" "a?b" \
    "$(utf8_terminal='' printable $'a\303\200b')"
# On one that does, they are kept where they are parts of characters.
# A byte that is not part of any character shows there as a mark of its
# own, or as nothing: it becomes "?" too.
check "printable: on one that does, they are kept as parts of characters, and only so" \
    $'a?31m Stra\303\237e' "$(printable $'a\23331m Stra\303\237e')"
check "printable: bytes that aren't UTF-8, one ? for each" $'x?y?z???\360\237\230\200??' \
    "$(printable $'x\377y\303z\355\240\200\360\237\230\200\342\202')"
# What is refused after a character's first byte is a longer spelling of
# a shorter character, or half of a UTF-16 pair, and nothing else.  The
# characters on either side of those are kept: the first character of
# three bytes and of four (U+0800 and U+10000, with U+00A1 for two), the
# last one before the halves and the first after them (U+D7FF and
# U+E000).  So are words of Hindi and Thai, whose letters start with
# 0xe0 as the longer spellings in three bytes do, and of Korean, many of
# whose letters start with 0xed as the halves do.
edges=$'\302\241 \340\240\200 \360\220\200\200 \355\237\277 \356\200\200 \340\244\271\340\244\277\340\244\202\340\244\246\340\245\200 \340\271\204\340\270\227\340\270\242 \355\225\234\352\265\255'
check "printable: the characters next to what isn't UTF-8 are kept" "$edges" "$(printable "$edges")"
check "printable: the last of the longer spellings in three bytes, one ? for each byte" "???" \
    "$(printable $'\340\237\277')"

# What the terminal takes is told from the locale: not from its name,
# which may be of a locale the system hasn't got, or leave UTF-8 unsaid,
# but from what the C library makes of it, as bash shows.
# terminal_for VAR=VALUE...: print 1 if ttp, started with only those
# locale variables, takes the terminal for a UTF-8 one, or else 0.
terminal_for() {
    (
        unset LC_ALL LC_CTYPE LANG
        # shellcheck disable=SC2016
        env "$@" "$BASH" -c 'source "$1"; echo "${utf8_terminal:-0}"' ttp "$ttp"
    ) 2> /dev/null
}
# one_char BYTES VAR=VALUE...: print 1 if bash, started with only those
# locale variables, takes BYTES for one character, or else 0.
one_char() {
    local text=$1
    shift
    (
        unset LC_ALL LC_CTYPE LANG
        # shellcheck disable=SC2016
        env "$@" "$BASH" -c 's=$1; test ${#s} -eq 1 && echo 1 || echo 0' sh "$text"
    ) 2> /dev/null
}
# in_utf8 VAR=VALUE...: print 1 if bash, started with only those locale
# variables, takes the two bytes of a UTF-8 character for one character.
in_utf8() {
    one_char $'\303\244' "$@"
}
# A UTF-8 locale that this system has.
utf8=
for locale in C.UTF-8 en_US.UTF-8; do
    if test "$(in_utf8 LC_ALL=$locale)" = 1; then
        utf8=$locale
        break
    fi
done
check "UTF-8 terminal: not in the C locale" 0 "$(terminal_for LC_ALL=C)"
if test -n "$utf8"; then
    check "UTF-8 terminal: in a UTF-8 locale" 1 "$(terminal_for LC_ALL=$utf8)"
    check "UTF-8 terminal: an empty LC_ALL counts for nothing" 1 "$(terminal_for LC_ALL= LANG=$utf8)"
    check "UTF-8 terminal: in one named by LANG" 1 "$(terminal_for LANG=$utf8)"
    check "UTF-8 terminal: LC_CTYPE counts before LANG" 1 "$(terminal_for LANG=C LC_CTYPE=$utf8)"
    check "UTF-8 terminal: LC_ALL counts before both" 0 "$(terminal_for LC_ALL=C LC_CTYPE=$utf8 LANG=$utf8)"
else
    echo "  (no UTF-8 locale found; skipping the tests that need one)"
fi
# Names that say one thing where the system may do another: a UTF-8
# locale it hasn't got (most systems then work in bytes), and a UTF-8
# locale whose name doesn't say so (where the system has it, or takes
# any name for UTF-8).  ttp goes by what the system does.
for setting in LANG=xx_XX.UTF-8 LC_ALL=xx_XX.utf8 LANG=en_IN LC_ALL=vi_VN TERM=dumb; do
    check "UTF-8 terminal: as the system takes $setting" "$(in_utf8 "$setting")" "$(terminal_for "$setting")"
done
# Nor is a locale UTF-8 for having characters of several bytes.  The two
# bytes that in_utf8 counts are one character in EUC-JP too, which is
# why ttp counts the three bytes of a euro sign.  macOS has an EUC-JP
# locale, and the GNU C library's localedef can make one where its
# sources are installed.  The two bytes counted here are one character
# in EUC-JP and none in UTF-8, so that a system which takes any locale's
# name for UTF-8 is not taken to have one.
euc=()
if test "$(one_char $'\244\242' LC_ALL=ja_JP.eucJP)" = 1; then
    euc=(LC_ALL=ja_JP.eucJP)
elif command -v localedef > /dev/null 2>&1; then
    mkdir -p "$tmp/locale"
    localedef -c -i ja_JP -f EUC-JP "$tmp/locale/ja_JP.eucJP" > /dev/null 2>&1
    if test "$(one_char $'\244\242' LOCPATH="$tmp/locale" LC_ALL=ja_JP.eucJP)" = 1; then
        euc=(LOCPATH="$tmp/locale" LC_ALL=ja_JP.eucJP)
    fi
fi
if test ${#euc[@]} -gt 0; then
    check "UTF-8 terminal: not in a locale of another encoding with long characters" 0 \
        "$(terminal_for "${euc[@]}")"
else
    echo "  (no EUC-JP locale found; skipping the test that needs one)"
fi
check "name_from: control characters become dashes" "evil-2j-corp" "$(name_from $'Evil\033[2J\r\nCorp\a')"
check "name_from: so do C1 controls and direction overrides" "a-b" "$(name_from $'a\302\233\342\200\256b')"
check "name_from: and characters that don't show" "git-hub" "$(name_from $'Git\342\200\213Hub\357\273\277')"
# A name is a file's name, so its UTF-8 is kept whole whatever the
# terminal takes.
check "name_from: UTF-8 is kept on a terminal that doesn't take it" $'stra\303\237e' \
    "$(utf8_terminal='' name_from $'Stra\303\237e')"
# A long label doesn't give a name too long to type, or for a file.
long=
for ((i = 0; i < 100; i++)); do
    long+=x
done
check "name_from: a long label is cut to 64 bytes" "${long:0:64}" "$(name_from "$long")"
check "name_from: a shorter one is not" "${long:0:64}" "$(name_from "${long:0:64}")"
check "name_from: the cut is not inside a UTF-8 character" "${long:0:63}" \
    "$(name_from "${long:0:63}"$'\303\251'"$long")"
check "name_from: nor inside a longer one" "${long:0:62}" "$(name_from "${long:0:62}"$'\342\202\254'"$long")"
check "name_from: a character that just fits is kept" "${long:0:62}"$'\303\251' \
    "$(name_from "${long:0:62}"$'\303\251'"$long")"
check "name_from: no dash is left at the cut" "${long:0:63}" "$(name_from "${long:0:63} $long")"
# A name is UTF-8 and nothing else: on macOS a file can't be called
# anything else.  A byte that is not part of a character becomes a dash:
# here a lone byte, the start of a character with no end, longer
# spellings of shorter characters (in three, four and two bytes), half
# of a UTF-16 pair, numbers past the last character, and at the end the
# start of a character with nothing after it, or with another start
# after it.  A four-byte character, and the last characters of all, are
# kept.
check "name_from: bytes that aren't UTF-8 become dashes" \
    $'a-b-c-d-e-f\360\237\230\200g-h-i-j-k\364\217\277\277l\337\277m\357\277\277n-\303\251o' \
    "$(name_from $'a\233b\342\202c\340\200\200d\355\240\200e\364\220\200\200f\360\237\230\200g\360\217\277\277h\300\200i\365\200\200\200j\301\277k\364\217\277\277l\337\277m\357\277\277n\303\303\251o\303')"
check "name_from: the last character of a label is kept" $'caf\303\251' "$(name_from $'Caf\303\251')"
check "name_from: so are the characters next to what isn't UTF-8" "${edges// /-}" "$(name_from "$edges")"
for name in $'a\033b' $'a\nb' $'a\tb' $'\177'; do
    check "valid_name: no control characters ($(printable "$name"))" no "$(valid_name "$name" && echo yes || echo no)"
done
check "valid_name: other characters are fine" yes "$(valid_name "Zoë's bank @home" && echo yes || echo no)"
# A key that ttp 1.2 saved under a name with a control character in it
# can still be named; nothing else that valid_name refuses can.
check "key_name: a control character is allowed" yes "$(key_name $'github\r' && echo yes || echo no)"
for name in '' ../x a/b .hidden -dash; do
    check "key_name: not '$name'" no "$(key_name "$name" && echo yes || echo no)"
done

# Names chosen in one import are compared without regard to case, as
# they may be the same file.
names=(GitHub)
check "name_taken: a name that differs only in case" yes \
    "$(keydir=$tmp/nokeys name_taken github && echo yes || echo no)"
check "name_taken: another name" no "$(keydir=$tmp/nokeys name_taken gitlab && echo yes || echo no)"
keydir=$tmp/nokeys name_taken github
check "name_taken: leaves the shell matching case" no "$(shopt -q nocasematch && echo yes || echo no)"
names=('a*')
check "name_taken: a name is not a pattern" no "$(keydir=$tmp/nokeys name_taken abc && echo yes || echo no)"
issuer=GitHub account=bob names=(GitHub)
check "suggest_name: not a name that differs only in case" github-bob "$(keydir=$tmp/nokeys suggest_name)"
names=()

# What is pasted or piped in to -C.  Typed, an empty line ends it;
# piped, every line is read, as a file can have empty lines anywhere.
paste_x="otpauth://totp/X?secret=$key"
paste_y="otpauth-migration://offline?data=EAEYASAA"
# pasted_from TYPING: print what pasted_uris takes from stdin.
pasted_from() {
    local pasted=''
    pasted_uris "$1"
    printf '%s' "$pasted"
}
check "pasted_uris: typed, an empty line ends them" "$paste_x" \
    "$(printf '%s\n\n%s\n' "$paste_x" "$paste_y" | pasted_from 1)"
check "pasted_uris: typed, so does a line of blanks" "$paste_x" \
    "$(printf '%s\n \t\n%s\n' "$paste_x" "$paste_y" | pasted_from 1)"
check "pasted_uris: piped, lines after an empty one are read too" "$paste_x"$'\n'"$paste_y" \
    "$(printf '%s\n\n \t\n\r\n%s\n' "$paste_x" "$paste_y" | pasted_from '')"
check "pasted_uris: blanks and carriage returns come off, and the last line needs no newline" \
    "$paste_x"$'\n'"QR-Code:$paste_y" \
    "$(printf ' \t%s\r\nQR-Code:%s \r' "$paste_x" "$paste_y" | pasted_from '')"
check "pasted_uris: so do a carriage return before a line and a tab after it" "$paste_x"$'\n'"$paste_y" \
    "$(printf '\r%s\t\n\t%s \n' "$paste_x" "$paste_y" | pasted_from '')"
check "pasted_uris: a byte-order mark comes off the first line" "$paste_x" \
    "$(printf '\357\273\277%s\n' "$paste_x" | pasted_from '')"
check "pasted_uris: but only there" "$paste_x" \
    "$(printf '%s\n\357\273\277%s\n' "$paste_x" "$paste_y" | pasted_from '' 2> /dev/null)"
check "pasted_uris: says when it ignores a line" \
    "$prog: ignoring a line that isn't an otpauth://totp/ or otpauth-migration:// URI" \
    "$(printf 'otpauth://hotp/X\n' | pasted_from '' 2>&1)"

# A passphrase is tried as typed, then as gpg's own prompt would have
# read it, which is how keys were saved before ttp read it itself.
forms_of() {
    local IFS='|'
    pass_forms "$1"
    printf '%s\n' "${forms[*]}"
}
check "pass_forms: a plain passphrase has one form" "correct horse" "$(forms_of "correct horse")"
check "pass_forms: a tab was a space, and control characters were dropped" \
    $'a\tb\033[Dc|a b[Dc' "$(forms_of $'a\tb\033[Dc')"
check "pass_forms: older gpg dropped bytes 0x80 to 0x9f on some systems" \
    $'Stra\303\237e|Stra\303e' "$(forms_of $'Stra\303\237e')"
check "pass_forms: all three" $'\t\303\200|\040\303\200|\040\303' "$(forms_of $'\t\303\200')"
check "pass_forms: never an empty form" $'\033' "$(forms_of $'\033')"

# A key that ttp saves under a passphrase of the first kind opens only
# where ttp reads the passphrase, and so does one under a passphrase too
# long for gpg's prompt: pass_note says so of a passphrase.  It can't
# tell what gpg's prompt makes of the bytes that some older gpg drops.
tabbed_note="has a tab or a control character in it, which gpg's own prompt wouldn't pass on as typed"
long_note="is longer than gpg's own prompt takes (255 bytes, or 501 with GnuPG 2.1)"
check "pass_note: nothing to say of a plain passphrase" "" "$(pass_note "correct horse" 2>&1)"
check "pass_note: a tab, and no name given" \
    "$prog: this passphrase $tabbed_note: for a code, or for -v, put -n first ('$prog -n service')" \
    "$(pass_note $'a\tb' 2>&1)"
check "pass_note: the key's name, when there is one" \
    "$prog: this passphrase $tabbed_note: for a code, or for -v, put -n first ('$prog -n my bank')" \
    "$(pass_note $'a\tb' "my bank" 2>&1)"
check "pass_note: is said on stderr" "" "$(pass_note $'a\tb' 2> /dev/null)"
# The key is saved by then: the note is no failure, nor is it one where
# nothing can be written to stderr.
check "pass_note: succeeds, with stderr closed too" "0 0" \
    "$(pass_note $'a\tb' 2> /dev/null; echo $?) $( (pass_note $'a\tb' 2>&-; echo $?) 2> /dev/null)"
# Nor is it one where stderr is a pipe that nothing reads any more,
# though writing to such a pipe ends the shell that writes.  (The FIFO
# is opened for reading as well, so that it can be opened for writing;
# after that nothing reads it.  If the tests were started with SIGPIPE
# ignored, the status says nothing: then no write ends a shell.)
#
# And none of the note is on stdout then.  With bash 3.2 on macOS it
# would be, were the redirection on the printf alone: what a write
# couldn't write is kept there, and is written as the subshell ends,
# to its stdout as it is by then.  Only a run on macOS shows this: its
# C library keeps what others drop.
if mkfifo "$tmp/deaf" 2> /dev/null; then
    # shellcheck disable=SC2094
    check "pass_note: succeeds, and says nothing on stdout, with stderr a pipe that nothing reads" "0" \
        "$(exec 8<> "$tmp/deaf" 9> "$tmp/deaf" 8<&-; pass_note $'a\tb' 2>&9; echo $?)"
else
    echo "  (can't make a FIFO; skipping the tests of a note that nothing reads)"
fi
# gpg's own prompt takes a question mark alone for a request for help,
# and asks again: it never hands one on.
check "pass_note: a question mark alone" \
    "$prog: this passphrase is a question mark alone, which gpg's own prompt takes for a request for help: for a code, or for -v, put -n first ('$prog -n service')" \
    "$(pass_note '?' 2>&1)"
check "pass_note: nothing to say of two question marks, of one among other characters, or of another character alone" "" \
    "$(pass_note '??' 2>&1; pass_note 'a?' 2>&1; pass_note '?b' 2>&1; pass_note 'x' 2>&1)"
for char in $'\001' $'\033' $'\037' $'\177'; do
    string_bytes "$char"
    check_contains "pass_note: control character ${bytes[0]}" "this passphrase $tabbed_note" \
        "$(pass_note "a${char}b" 2>&1)"
done
for char in ' ' '~' $'\200' $'\237' $'\240' $'\377' $'\303\237'; do
    string_bytes "$char"
    check "pass_note: nothing to say of byte ${bytes[*]}" "" "$(pass_note "a${char}b" 2>&1)"
done
long=$(printf '%0255d' 0)
check "pass_note: nothing to say of 255 bytes" "" "$(pass_note "$long" 2>&1)"
check "pass_note: 256 bytes" \
    "$prog: this passphrase $long_note: for a code, or for -v, put -n first ('$prog -n service')" \
    "$(pass_note "0$long" 2>&1)"
check "pass_note: 256 bytes with a tab among them: one thing is said" \
    "$prog: this passphrase $tabbed_note: for a code, or for -v, put -n first ('$prog -n service')" \
    "$(pass_note $'\t'"$long" 2>&1)"

########################################################################
# Command-line tests: run ttp as a program, with a file standing in for
# the terminal it reads passphrases from.

real_gpg=$(command -v gpg) || { echo "gpg is required"; exit 1; }
echo "Testing the ttp command, with $("$real_gpg" --version | sed -n 1p)"
mkdir -p "$tmp/bin" "$tmp/failbin" "$tmp/gnupg" "$tmp/config"
chmod 700 "$tmp/gnupg"
# Weak defaults, so the tests show that ttp asks for strong encryption
# itself rather than relying on gpg's defaults.
# (With a count of 1024 or less, gpg would ask gpg-agent for one.)
cat > "$tmp/gnupg/gpg.conf" <<'EOF'
cipher-algo AES128
s2k-cipher-algo AES128
s2k-digest-algo SHA1
s2k-count 1025
EOF
# qrencode stand-in that prints what it would encode.
cat > "$tmp/bin/qrencode" <<'EOF'
#!/bin/sh
cat
echo
EOF
# gpg stand-in that always fails.
printf '#!/bin/sh\nexit 2\n' > "$tmp/failbin/gpg"
chmod +x "$tmp/bin/qrencode" "$tmp/failbin/gpg"

export PATH="$tmp/bin:$PATH" GNUPGHOME="$tmp/gnupg" XDG_CONFIG_HOME="$tmp/config"
unset DISPLAY WAYLAND_DISPLAY
# On a Mac ttp leaves X11 alone and uses pbcopy.  The tests of X11 and
# Wayland must run there too, so they all say they are on Linux, apart
# from the ones that try the Mac's way.  bash keeps an OSTYPE it is given.
export OSTYPE=linux-gnu

# ttp reads passphrases from the terminal.  The tests give it a file in
# place of one: runt writes what to type there, and everything else
# reads the test passphrase from $tmp/tty.
printf 'test-passphrase\n' > "$tmp/tty"

# ttp_cmd ARGS...: run ttp as a program of its own, as "$BASH" "$ttp"
# would, but with $tmp/tty as its terminal, one that takes UTF-8.  ttp
# only calls main when it is run, not when it is sourced, so this
# sources it and calls main.
# shellcheck disable=SC2016
ttp_main='source "$1"; ttydev=$2; utf8_terminal=1; noagent=1; shift 2; main "$@"'
ttp_cmd() {
    "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" "$@"
}

# quiet: copy stdin to stdout without the passphrase prompt, and without
# ttp's warning that a code is about to expire, which depends on when a
# test runs.  The expiry tests check the warning itself.
quiet() {
    local line
    while IFS= read -r line; do
        case "$line" in
            "Passphrase: ") ;;
            *": this code expires in "[0-9]*s) ;;
            *) printf '%s\n' "$line" ;;
        esac
    done
}

# run ARGS...: run ttp, setting $out and $rc.
run() {
    out=$(ttp_cmd "$@" 2>&1)
    rc=$?
    out=$(printf '%s\n' "$out" | quiet)
}

# runt ANSWERS ARGS...: like run, but type ANSWERS (with \n escapes) at
# the prompts ttp reads from the terminal, such as for passphrases.  It
# calls ttp's main, sourced above, in a subshell, as main exits.
runt() {
    printf '%b' "$1" > "$tmp/answers"
    shift
    out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers main "$@" 2>&1)
    rc=$?
}

# check_kind NAME KIND FILE: check what key_kind makes of FILE.  It
# reads gpg's listing of the file's packets, so when it is wrong, show
# that: a new gpg may word it differently.
check_kind() {
    local kind
    kind=$(key_kind "$3")
    check "$1" "$2" "$kind"
    if test "$kind" != "$2"; then
        "$real_gpg" --batch --list-only --list-packets "$3" 2>&1 < /dev/null | sed 's/^/      | /'
    fi
}

# The first key's passphrase is asked for twice.
runt 'test-passphrase\ntest-passphrase\n' -xc demo <<< "$key"
check "-xc: exit status" 0 "$rc"
check_contains "-xc first key: asks for a new passphrase" "New passphrase: " "$out"
check_contains "-xc first key: asks again to confirm it" "Repeat passphrase: " "$out"
check "-xc: key file created" yes "$(test -f "$tmp/config/ttp/demo.gpg" && echo yes)"
# ls is the portable way to read permissions; stat differs across systems.
# shellcheck disable=SC2012
check "-xc: key file is private" "-rw-------" "$(ls -l "$tmp/config/ttp/demo.gpg" | cut -c1-10)"
packets=$("$real_gpg" --batch --pinentry-mode loopback --passphrase test-passphrase \
    --list-packets "$tmp/config/ttp/demo.gpg" 2>&1)
check_contains "-xc: key encrypted with AES-256" "cipher 9," "$packets"
check_contains "-xc: passphrase hashed with SHA-512" "hash 10" "$packets"
check_contains "-xc: passphrase hashed the most times gpg allows" "count 65011712" "$packets"

# main lowers the core dump limit, if the system lets the test raise it.
if ulimit -c unlimited 2> /dev/null; then
    check "core dumps disabled" 0 \
        "$(ulimit -c unlimited; keydir=$tmp/config/ttp main -l > /dev/null; ulimit -c)"
fi

# A key saved with older, weaker settings, made directly with gpg and the
# weak test defaults rather than through ttp.
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback \
    --passphrase test-passphrase -q -c -o "$tmp/config/ttp/oldkey.gpg"
# Keys that are strong except for one setting each.
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback \
    --passphrase test-passphrase -q --cipher-algo AES256 --s2k-digest-algo SHA1 \
    --s2k-count 65011712 -c -o "$tmp/config/ttp/oldhash.gpg"
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback \
    --passphrase test-passphrase -q --cipher-algo AES256 --s2k-digest-algo SHA512 \
    -c -o "$tmp/config/ttp/oldcount.gpg"
"$BASH" "$ttp" -l > "$tmp/stdout" 2> "$tmp/stderr"
check "-l with old keys: names on stdout" "demo"$'\n'"oldcount"$'\n'"oldhash"$'\n'"oldkey" "$(cat "$tmp/stdout")"
check "-l with old keys: names them on stderr" \
    "ttp: these keys use older encryption; upgrade them all with 'ttp -R', or each with 'ttp -r service': oldcount, oldhash, oldkey" \
    "$(cat "$tmp/stderr")"
rm -f "$tmp/config/ttp/oldhash.gpg" "$tmp/config/ttp/oldcount.gpg"

ttp_cmd -x oldkey > "$tmp/stdout" 2> "$tmp/stderr"
check "-x with an old key: prints a code" 6 "$(tr -d '\n' < "$tmp/stdout" | wc -c | tr -d ' ')"
check_contains "-x with an old key: suggests -r" "run 'ttp -r oldkey' to upgrade it" "$(cat "$tmp/stderr")"
ttp_cmd -x demo > /dev/null 2> "$tmp/stderr"
check "-x with a current key: no upgrade hint" no \
    "$(grep -q 'older encryption' "$tmp/stderr" && echo yes || echo no)"

# -r must leave the old key in place whenever it fails.
cp "$tmp/config/ttp/oldkey.gpg" "$tmp/oldkey.backup"
mkdir -p "$tmp/noencbin"
# A gpg that decrypts but fails to encrypt.
cat > "$tmp/noencbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -c "*) exit 2 ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/noencbin/gpg"
for how in "wrong passphrase" "gpg fails to encrypt"; do
    case $how in
        wrong*) runt 'wrong-passphrase\n' -xr oldkey ;;
        *) PATH="$tmp/noencbin:$PATH" runt 'test-passphrase\n' -xr oldkey ;;
    esac
    check "-xr failing ($how): exit status" 1 "$rc"
    check "-xr failing ($how): key unchanged" same \
        "$(cmp -s "$tmp/oldkey.backup" "$tmp/config/ttp/oldkey.gpg" && echo same || echo changed)"
    check "-xr failing ($how): no temporary file" no \
        "$(test -e "$tmp/config/ttp/.oldkey.gpg.new" && echo yes || echo no)"
done
check_contains "-xr with a wrong passphrase: message" "that passphrase doesn't open oldkey's key" \
    "$(runt 'wrong-passphrase\n' -xr oldkey; echo "$out")"

before=$(echo "$key" | totp)
runt 'test-passphrase\n' -xr oldkey
check "-xr: exit status" 0 "$rc"
check_contains "-xr: message" "Re-encrypted oldkey's key." "$out"
check "-xr: asks for the passphrase once, and keeps it" 1 \
    "$(printf '%s\n' "$out" | grep -ci 'passphrase: ')"
packets=$("$real_gpg" --batch --pinentry-mode loopback --passphrase test-passphrase \
    --list-packets "$tmp/config/ttp/oldkey.gpg" 2>&1)
check_contains "-xr: now AES-256" "cipher 9," "$packets"
check_contains "-xr: now SHA-512" "hash 10" "$packets"
check_contains "-xr: now the most iterations" "count 65011712" "$packets"
# ls is the portable way to read permissions; stat differs across systems.
# shellcheck disable=SC2012
check "-xr: key file is private" "-rw-------" "$(ls -l "$tmp/config/ttp/oldkey.gpg" | cut -c1-10)"
check "-xr: no temporary file" no "$(test -e "$tmp/config/ttp/.oldkey.gpg.new" && echo yes || echo no)"
ttp_cmd -x oldkey > "$tmp/stdout" 2> "$tmp/stderr"
after=$(echo "$key" | totp)
code=$(cat "$tmp/stdout")
check "-xr: same codes as before" yes \
    "$(test "$code" = "$before" -o "$code" = "$after" && echo yes || echo "no ($code)")"
check "-xr: no more upgrade hint" "" "$(quiet < "$tmp/stderr")"
"$BASH" "$ttp" -l > /dev/null 2> "$tmp/stderr"
check "-l after -xr: nothing to upgrade" "" "$(cat "$tmp/stderr")"

run -xr nosuch
check "-xr unknown service: exit status" 1 "$rc"
check_contains "-xr unknown service: message" "no key for nosuch" "$out"
rm -f "$tmp/config/ttp/oldkey.gpg"

# A key as gpg before 2.1 saved it by default, and so as the original ga
# did: CAST5 with no integrity check.  Current gpg can't write one, so
# this one was built by hand; it holds the RFC key, under the test
# passphrase.  gpg now refuses such a file unless told to go on, after
# printing what it decrypted.
# legacy_key FILE: write that key file.
legacy_key() {
    # shellcheck disable=SC2059
    printf '\303\015\004\003\003\002\241\242\243\244\245\246\247\250\140\311\047\164\010\032\303\254\251\143\134\063\222\125\355\150\154\116\054\044\327\063\354\115\142\022\071\164\130\115\056\045\222\362\355\126\342\164\001\360\237\025' > "$1"
}
legacy_key "$tmp/config/ttp/legacy.gpg"
check_kind "legacy key: kind" legacy "$tmp/config/ttp/legacy.gpg"
check_kind "current key: kind" current "$tmp/config/ttp/demo.gpg"
check_kind "not a key file: no kind" "" "$ttp"
# GnuPG 2.5 doesn't name the integrity check when it lists a packet that
# has one, as earlier ones do ("mdc_method: 2").  A stand-in lists a
# file as 2.5 does, so that the tests try that with any gpg.
# gpg_listing_without DIR PATTERN: make $tmp/DIR/gpg, a gpg whose listing
# of a file's packets lacks the lines that match PATTERN.
gpg_listing_without() {
    mkdir -p "$tmp/$1"
    cat > "$tmp/$1/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" --list-packets "*)
        "$real_gpg" "\$@" | grep -v '$2'
        exit 0
        ;;
esac
exec "$real_gpg" "\$@"
EOF
    chmod +x "$tmp/$1/gpg"
}
gpg_listing_without gpg25bin 'mdc_method:'
check "current key, listed as gpg 2.5 lists it: kind" current \
    "$(gpgcmd=$tmp/gpg25bin/gpg key_kind "$tmp/config/ttp/demo.gpg")"
check "legacy key, listed as gpg 2.5 lists it: kind" legacy \
    "$(gpgcmd=$tmp/gpg25bin/gpg key_kind "$tmp/config/ttp/legacy.gpg")"
"$BASH" "$ttp" -l > /dev/null 2> "$tmp/stderr"
check_contains "legacy key: -l says it uses older encryption" "older encryption" "$(cat "$tmp/stderr")"
# Where it can't say so, as with stderr closed, the keys are listed all
# the same, and that is no failure.
"$BASH" "$ttp" -l > "$tmp/stdout" 2>&-
rc=$?
check "legacy key: -l with stderr closed: the keys are listed, and no failure" "0 legacy" \
    "$rc $(grep -x legacy "$tmp/stdout")"
before=$(echo "$key" | totp)
ttp_cmd -x legacy > "$tmp/stdout" 2> "$tmp/stderr"
rc=$?
after=$(echo "$key" | totp)
code=$(cat "$tmp/stdout")
check "legacy key: getting a code: exit status" 0 "$rc"
check "legacy key: getting a code: the code" yes \
    "$(test "$code" = "$before" -o "$code" = "$after" && echo yes || echo "no ($code)")"
check_contains "legacy key: getting a code: suggests -r" "run 'ttp -r legacy' to upgrade it" "$(cat "$tmp/stderr")"
run -xv legacy
check "legacy key: -xv shows it" "otpauth://totp/legacy?secret=$key&issuer=legacy" \
    "$(printf '%s\n' "$out" | grep otpauth)"
# It is the newest key, so its passphrase is the one a new key must use.
runt 'wrong-passphrase\n' -xc afterlegacy <<< "$key"
check "legacy key: -xc with the wrong passphrase: exit status" 1 "$rc"
runt 'test-passphrase\n' -xc afterlegacy <<< "$key"
check "legacy key: -xc accepts its passphrase: exit status" 0 "$rc"
rm -f "$tmp/config/ttp/afterlegacy.gpg"
cp "$tmp/config/ttp/legacy.gpg" "$tmp/legacy.backup"
runt 'wrong-passphrase\n' -xr legacy
check "legacy key: -xr with the wrong passphrase: exit status" 1 "$rc"
check "legacy key: -xr with the wrong passphrase: key unchanged" same \
    "$(cmp -s "$tmp/legacy.backup" "$tmp/config/ttp/legacy.gpg" && echo same || echo changed)"
runt 'test-passphrase\n' -xr legacy
check "legacy key: -xr: exit status" 0 "$rc"
check_contains "legacy key: -xr: message" "Re-encrypted legacy's key." "$out"
check_kind "legacy key: -xr: now current" current "$tmp/config/ttp/legacy.gpg"
run -x legacy
check "legacy key: -xr: same key" yes \
    "$(test "$out" = "$(echo "$key" | totp)" -o "$out" = "$after" && echo yes || echo "no ($out)")"
rm -f "$tmp/config/ttp/legacy.gpg"

# A key file changed after it was saved (or damaged on disk).  gpg
# prints what it decrypts and only then reports that the integrity
# check failed, which must not become a code.  With no compression, one
# changed bit in the file changes one bit of the key: a Y to an X.
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback --passphrase test-passphrase \
    -q --rfc4880 --cipher-algo AES256 --compress-algo none -c -o "$tmp/whole.gpg"
# flipped FILE AT MASK: print FILE with the bits of MASK changed in the
# byte at offset AT.  The byte is read with bash, as not every od takes
# the same options.  A null byte reads as nothing.
flipped() {
    local char byte
    IFS= read -r -d '' -n 1 char < <(dd if="$1" bs=1 skip="$2" count=1 2> /dev/null)
    string_bytes "$char"
    byte=${bytes[0]:-0}
    dd if="$1" bs=1 count="$2" 2> /dev/null
    # shellcheck disable=SC2059
    printf "\\$(printf '%03o' $((byte ^ $3)))"
    dd if="$1" bs=1 skip=$(($2 + 1)) 2> /dev/null
}
size=$(wc -c < "$tmp/whole.gpg" | tr -d ' ')
flipped "$tmp/whole.gpg" $((size - 30)) 1 > "$tmp/config/ttp/changed.gpg"
check "changed key file: gpg still prints a key, a changed one" "${key:0:25}X${key:26}" \
    "$("$real_gpg" --batch --pinentry-mode loopback --passphrase test-passphrase -q \
        -d "$tmp/config/ttp/changed.gpg" 2> /dev/null)"
# The test's gpg defaults are weak, so it is "old", but not "legacy".
check_kind "changed key file: has an integrity check" old "$tmp/config/ttp/changed.gpg"
for mode in -x -xv; do
    run $mode changed
    check "changed key file: $mode: exit status" 1 "$rc"
    check_contains "changed key file: $mode: gpg's reason" "encrypted message has been manipulated" "$out"
    check_contains "changed key file: $mode: message" "ttp: couldn't decrypt changed's key" "$out"
    case "$out" in
        *[0-9][0-9][0-9][0-9][0-9][0-9]*|*otpauth*|*"that passphrase"*)
            fail "changed key file: $mode: printed a key's code or URI, or blamed the passphrase" "$out"
            ;;
    esac
done
cp "$tmp/config/ttp/changed.gpg" "$tmp/changed.backup"
runt 'test-passphrase\n' -xr changed
check "changed key file: -xr: exit status" 1 "$rc"
check "changed key file: -xr: file left alone" same \
    "$(cmp -s "$tmp/changed.backup" "$tmp/config/ttp/changed.gpg" && echo same || echo changed)"
# While such a file is the newest, no key can be added, as a new key's
# passphrase is checked with the newest key.  gpg's account of what it
# did says that it was the file's integrity check that failed, so ttp
# can say what gets past that: and it does, as with the file moved away
# the key is saved.  (The file's name has a control character in it,
# which is not shown.)
mkdir -p "$tmp/dmg"
cp "$tmp/whole.gpg" "$tmp/dmg/good.gpg"
touch -t 200001010000 "$tmp/dmg/good.gpg"
cp "$tmp/config/ttp/changed.gpg" "$tmp/dmg/"$'chan\033[2Jged.gpg'
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/dmg ttydev=$tmp/answers main -xc after 2>&1 <<< "$key")
check "changed key file, the newest: -xc: exit status" 1 "$?"
check_contains "changed key file, the newest: -xc: gpg's reason" "encrypted message has been manipulated" "$out"
check "changed key file, the newest: -xc: what it is, and what to do about it" \
    "$prog: chan?[2Jged's key, your newest, is damaged, so the passphrase can't be checked with it; to add keys, move $tmp/dmg/chan?[2Jged.gpg away" \
    "$(printf '%s\n' "$out" | tail -n 1)"
check "changed key file, the newest: -xc: no key saved, and no control character shown" "no 0" \
    "$(test -e "$tmp/dmg/after.gpg" && echo yes || echo no) $(printf '%s\n' "$out" | grep -c $'\033')"
mv "$tmp/dmg/"$'chan\033[2Jged.gpg' "$tmp/changed.moved"
out=$(keydir=$tmp/dmg ttydev=$tmp/answers main -xc after 2>&1 <<< "$key")
check "changed key file moved away: -xc saves the key" "0 yes" \
    "$? $(test -f "$tmp/dmg/after.gpg" && echo yes || echo no)"
# When gpg fails for another reason, the newest key file may be a good
# one: nothing is said of moving it.  This gpg fails to decrypt, with a
# reason of its own and no account of an integrity check.
rm -f "$tmp/dmg/after.gpg"
mkdir -p "$tmp/brokenbin"
cat > "$tmp/brokenbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        cat > /dev/null
        echo "gpg: something of its own went wrong" >&2
        exit 2
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/brokenbin/gpg"
out=$(keydir=$tmp/dmg ttydev=$tmp/answers gpgcmd=$tmp/brokenbin/gpg main -xc after 2>&1 <<< "$key")
check "-xc when gpg can't decrypt the newest key file for a reason of its own: exit status" 1 "$?"
check "-xc when gpg can't decrypt the newest key file for a reason of its own: gpg's words, and no advice to move the file" \
    "gpg: something of its own went wrong"$'\n'"$prog: couldn't decrypt good's key, your newest, to check the passphrase" \
    "$(printf '%s\n' "$out" | tail -n 2)"
check "-xc when gpg can't decrypt the newest key file for a reason of its own: no key saved" no \
    "$(test -e "$tmp/dmg/after.gpg" && echo yes || echo no)"
# Damage shows in a second way in a key file as ttp saves it, which is
# compressed: what gpg decrypts may not uncompress, and gpg stops there,
# before it gets to the integrity check.  That is the file's fault as
# well.  The bit changed here is in the first byte of the compressed
# data, 20 bytes into what is encrypted, which starts 18 bytes into the
# file: it makes the first compressed block one of a kind that there
# isn't.
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback --passphrase test-passphrase \
    -q --rfc4880 --cipher-algo AES256 --compress-algo zip -c -o "$tmp/packed.gpg"
mkdir -p "$tmp/zdmg"
cp "$tmp/whole.gpg" "$tmp/zdmg/good.gpg"
touch -t 200001010000 "$tmp/zdmg/good.gpg"
flipped "$tmp/packed.gpg" 38 4 > "$tmp/zdmg/squashed.gpg"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/zdmg ttydev=$tmp/answers main -xc after 2>&1 <<< "$key")
check "key file that can't be uncompressed, the newest: -xc: exit status" 1 "$?"
check_contains "key file that can't be uncompressed, the newest: -xc: gpg's reason" "zlib inflate problem" "$out"
check "key file that can't be uncompressed, the newest: -xc: what it is, and what to do about it" \
    "$prog: squashed's key, your newest, is damaged, so the passphrase can't be checked with it; to add keys, move $tmp/zdmg/squashed.gpg away" \
    "$(printf '%s\n' "$out" | tail -n 1)"
check "key file that can't be uncompressed, the newest: -xc: no key saved" no \
    "$(test -e "$tmp/zdmg/after.gpg" && echo yes || echo no)"
out=$(noagent='' keydir=$tmp/zdmg ttydev=$tmp/answers main -n -x squashed 2>&1)
check "key file that can't be uncompressed: -n -x: the key couldn't be decrypted, and no code" \
    "1 $prog: couldn't decrypt squashed's key no" \
    "$? $(printf '%s\n' "$out" | tail -n 1) $(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
# Every gpg says the same of the other way of compressing (bzip2), with
# a number for what is wrong with the data, and by its source GnuPG
# 2.4.9 says both without the "Fatal" and adds a line to its account.
# This stand-in fails as gpg does, having said what is in $tmp/gpg-says,
# and in its account what is in $tmp/gpg-said.  Below, each line has
# what gpg fails with, whether that is the file's fault, what gpg says
# and what it puts in its account (each in one line, or in more).  The
# fault is the file's, too, where its data asks for a dictionary, which
# gpg has none of: of that gpg says a number after the words.  It is not
# the file's where gpg had no memory to uncompress with, which it says
# in the same words with the number for that after them (and with the
# same line in its account), or in words much like them where it could
# not so much as start.  Nor where the words stand inside another line
# of gpg's, as the name of what was encrypted can, which gpg says when
# it is set to say more; nor where gpg didn't begin to decrypt, as with
# a file that it can't open, whose name it says: GnuPG 2.2 and older
# say a newline in the name of such a file as it is, so that the words
# can start a line.  And a line of the account counts only by itself,
# to be safe: one ends with a name that whoever made the file chose,
# though gpg writes a space or a newline in it as "%20" or "%0A".
mkdir -p "$tmp/dmgbin"
cat > "$tmp/dmgbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        cat > /dev/null
        cat "$tmp/gpg-said" >&6
        cat "$tmp/gpg-says" >&2
        exit 2
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/dmgbin/gpg"
while IFS='|' read -r what fault says said; do
    printf '%b\n' "$says" > "$tmp/gpg-says"
    if [ -n "$said" ]; then printf '%b\n' "$said"; fi > "$tmp/gpg-said"
    case $fault in
        yes) set -- "$prog: good's key, your newest, is damaged, so the passphrase can't be checked with it; to add keys, move $tmp/dmg/good.gpg away" ;;
        *) set -- "$prog: couldn't decrypt good's key, your newest, to check the passphrase" ;;
    esac
    out=$(keydir=$tmp/dmg ttydev=$tmp/answers gpgcmd=$tmp/dmgbin/gpg main -xc after 2>&1 <<< "$key")
    check "-xc when gpg fails with $what: exit status, and whether the file is called damaged" "1 $1" \
        "$? $(printf '%s\n' "$out" | tail -n 1)"
done <<'EOF'
gpg's words for data that can't be uncompressed|yes|gpg: Fatal: zlib inflate problem: invalid block type|[GNUPG:] BEGIN_DECRYPTION
the same as GnuPG 2.4.9 has it|yes|gpg: AES256.CFB encrypted data\ngpg: zlib inflate problem: invalid stored block lengths|[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] ERROR zlib.inflate 33554521
its words, with more said after them|yes|gpg: zlib inflate problem: invalid block type\ngpg: secmem usage: 64/65536 bytes in 2 blocks|[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] ERROR zlib.inflate 33554521
its number for data that asks for a dictionary|yes|gpg: Fatal: zlib inflate problem: rc=2|[GNUPG:] BEGIN_DECRYPTION
its words after a name that has "gpg: Fatal: " in it|yes|gpg: original file name='gpg: Fatal: '\ngpg: Fatal: zlib inflate problem: invalid block type|[GNUPG:] BEGIN_DECRYPTION
its words for the other compression|yes|gpg: Fatal: bz2lib inflate problem: rc=-4|[GNUPG:] BEGIN_DECRYPTION
its other number for the other compression|yes|gpg: Fatal: bz2lib inflate problem: rc=-5|[GNUPG:] BEGIN_DECRYPTION
the same for the other compression as GnuPG 2.4.9 has it|yes|gpg: AES256.CFB encrypted data\ngpg: bz2lib inflate problem: rc=-4|[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] ERROR bzip2.inflate 33554521
its number for the other compression, with more said after it|yes|gpg: bz2lib inflate problem: rc=-5\ngpg: secmem usage: 64/65536 bytes in 2 blocks|[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] ERROR bzip2.inflate 33554521
its account of a failed integrity check|yes|gpg: something of its own went wrong|[GNUPG:] BADMDC
no memory to uncompress with|no|gpg: Fatal: zlib inflate problem: rc=-4|[GNUPG:] BEGIN_DECRYPTION
no memory to uncompress with, as GnuPG 2.4.9 has it|no|gpg: AES256.CFB encrypted data\ngpg: zlib inflate problem: rc=-4|[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] ERROR zlib.inflate 33554521
no memory for the other compression|no|gpg: Fatal: bz2lib inflate problem: rc=-3|[GNUPG:] BEGIN_DECRYPTION
no memory for the other compression, as GnuPG 2.4.9 has it|no|gpg: bz2lib inflate problem: rc=-3|[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] ERROR bzip2.inflate 33554521
no memory to start uncompressing with|no|gpg: Fatal: zlib problem: out of core|[GNUPG:] BEGIN_DECRYPTION
the words inside the name of what was encrypted|no|gpg: original file name='gpg: Fatal: zlib inflate problem: x'|[GNUPG:] BEGIN_DECRYPTION
the words for the other compression inside such a name|no|gpg: original file name='gpg: bz2lib inflate problem: rc=-4'|[GNUPG:] BEGIN_DECRYPTION
the words at the start of a line, in the name of a file that gpg can't open|no|gpg: can't open '/keys/x\ngpg: zlib inflate problem: y.gpg': Permission denied\ngpg: decrypt_message failed: Permission denied|[GNUPG:] FAILURE decrypt 33587201
the words for the other compression in such a name|no|gpg: can't open '/keys/x\ngpg: Fatal: bz2lib inflate problem: rc=-4.gpg': Permission denied\ngpg: decrypt_message failed: Permission denied|[GNUPG:] FAILURE decrypt 33587201
BADMDC inside another line of its account|no|gpg: something of its own went wrong|[GNUPG:] PLAINTEXT 62 0 [GNUPG:] BADMDC
its words, with BEGIN_DECRYPTION inside another line of its account|no|gpg: Fatal: zlib inflate problem: invalid block type|[GNUPG:] PLAINTEXT 62 0 [GNUPG:] BEGIN_DECRYPTION
EOF
rm -f "$tmp/config/ttp/changed.gpg"
# The same with a key saved as ttp saves them, which is "current".
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback --passphrase test-passphrase \
    -q --rfc4880 --cipher-algo AES256 --s2k-cipher-algo AES256 --s2k-digest-algo SHA512 --s2k-mode 3 \
    --s2k-count 65011712 --compress-algo none -c -o "$tmp/strong.gpg"
size=$(wc -c < "$tmp/strong.gpg" | tr -d ' ')
flipped "$tmp/strong.gpg" $((size - 30)) 1 > "$tmp/config/ttp/changed.gpg"
check_kind "changed key file saved with ttp's settings: kind" current "$tmp/config/ttp/changed.gpg"
run -x changed
check "changed key file saved with ttp's settings: -x: exit status" 1 "$rc"
check_contains "changed key file saved with ttp's settings: -x: gpg's reason" \
    "encrypted message has been manipulated" "$out"
rm -f "$tmp/config/ttp/changed.gpg"

# A file with no integrity check that names a newer cipher, AES here, is
# not a legacy key.  gpg never left the check out with such a cipher, and
# if ttp let these through, a key file that has a check could be changed
# into one that seems never to have had it.
# shellcheck disable=SC2059
printf '\303\015\004\007\003\002\241\242\243\244\245\246\247\250\140\311\057\065\370\324\134\045\003\043\352\223\251\151\305\101\024\050\053\101\017\111\255\222\040\116\014\160\011\304\251\024\300\235\015\010\202\156\377\203\350\142\327\336\366\152\241\243\002\156' \
    > "$tmp/config/ttp/nocheck.gpg"
check_kind "AES file with no integrity check: not a legacy key" unchecked "$tmp/config/ttp/nocheck.gpg"
run -x nocheck
check "AES file with no integrity check: exit status" 1 "$rc"
check_contains "AES file with no integrity check: message" "ttp: couldn't decrypt nocheck's key" "$out"
check_contains "AES file with no integrity check: says why, and what can be done" \
    "ttp: $tmp/config/ttp/nocheck.gpg has no integrity check, so ttp won't use it; if you trust the file, 'gpg --ignore-mdc-error -d' shows the key in it: move the file away, then save the key again with 'ttp -c'" "$out"
# (The temporary directory's name may have digits in it.)
case "${out//"$tmp"/}" in
    *[0-9][0-9][0-9][0-9][0-9][0-9]*) fail "AES file with no integrity check: printed a code" "$out" ;;
esac
# -r and -R can't upgrade it, so -l doesn't say to.
"$BASH" "$ttp" -l > /dev/null 2> "$tmp/stderr"
check "AES file with no integrity check: -l doesn't say to upgrade it" "" "$(cat "$tmp/stderr")"
# gpg before 2.2.8 refused such a file only under some ciphers.  Under
# one with blocks of 64 bits, as the four old ones have, or under
# Twofish, it warned, printed what it decrypted and ended well.  This
# file names Twofish, and holds the RFC key under the test passphrase:
# gpg 2.1.11 saved it, told to leave the integrity check out.  ttp uses
# what gpg prints only if gpg reports that the check passed, so with
# any gpg it gives no code from this file, and says of it what it says
# of the other.
printf '\214\015\004\012\003\002\074\017\003\376\333\120\002\041\140\311\073\255\117\376\047\043\104\042\172\272\222\111\113\316\227\143\336\031\276\332\244\371\276\061\355\324\211\032\145\003\113\174\347\355\147\101\377\244\272\340\073\141\232\337\063\353\174\057\047\275\077\270\134\123\062\110\033\227\314\177' \
    > "$tmp/config/ttp/twofish.gpg"
check_kind "Twofish file with no integrity check: not a legacy key" unchecked "$tmp/config/ttp/twofish.gpg"
run -x twofish
check "Twofish file with no integrity check: exit status" 1 "$rc"
check_contains "Twofish file with no integrity check: says why" \
    "ttp: $tmp/config/ttp/twofish.gpg has no integrity check, so ttp won't use it" "$out"
check "Twofish file with no integrity check: says that, that the key couldn't be decrypted, and no more of its own" \
    "2 ttp: couldn't decrypt twofish's key" "$(printf '%s\n' "$out" | grep -c '^ttp: ') $(printf '%s\n' "$out" | tail -n 1)"
case "${out//"$tmp"/}" in
    *[0-9][0-9][0-9][0-9][0-9][0-9]*) fail "Twofish file with no integrity check: printed a code" "$out" ;;
esac
rm -f "$tmp/config/ttp/twofish.gpg"
# A file with no integrity check is a legacy key whichever of the four
# old ciphers its passphrase packet names, and with no other: not a
# newer cipher, and not a number next to the old ones that stands for
# no cipher gpg has (0, 5 and 6).  Only gpg's listing is read for this,
# so the data here can be anything.
for cipher in 0 1 2 4 5 6 8 9 10 11 12 13; do
    # shellcheck disable=SC2059
    printf "\\303\\015\\004\\$(printf '%03o' "$cipher")\\003\\002\\241\\242\\243\\244\\245\\246\\247\\250\\140\\311\\014\\001\\002\\003\\004\\005\\006\\007\\010\\011\\012\\013\\014" > "$tmp/cipher.gpg"
    case $cipher in
        [124]) want=legacy ;;
        *) want=unchecked ;;
    esac
    check_kind "file with no integrity check that names cipher $cipher: kind" "$want" "$tmp/cipher.gpg"
done
# Nor is it one when its passphrase packet names an old cipher but holds
# a key of its own for the data, which may then be in any cipher.  Old
# gpg never wrote that.
# shellcheck disable=SC2059
printf '\303\036\004\003\003\002\021\022\023\024\025\026\027\030\140\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017\020\021\311\014\001\002\003\004\005\006\007\010\011\012\013\014' > "$tmp/cipher.gpg"
check_kind "file with no integrity check whose passphrase packet holds a key for the data: not a legacy key" \
    unchecked "$tmp/cipher.gpg"
# The file is always the same, so this passphrase is always wrong for it.
runt 'wrong-passphrase\n' -x nocheck
check_contains "AES file with no integrity check, wrong passphrase: says that" \
    "that passphrase doesn't open nocheck's key" "$out"
check "AES file with no integrity check, wrong passphrase: and no more" no \
    "$(printf '%s\n' "$out" | grep -q 'integrity check' && echo yes || echo no)"

# A key file is one passphrase packet and then one packet of encrypted
# data, as gpg writes it.  Of a file made up in any other way gpg makes
# what it can, and may not need the passphrase to.  What isn't encrypted
# it copies out, and what is encrypted to a public key as well it
# decrypts with the private key.  Of a passphrase packet with no data it
# makes nothing, and reports success.  Data that comes before its
# passphrase packet it decrypts as PGP 2 wrote it, where nothing shows
# whether the passphrase is right.  ttp would then give a code, or take
# a passphrase for the right one, whatever was typed, from a file that
# anyone could have put there.  Such a file is "foreign", and gpg is not
# asked to decrypt it.  Here:
#   plain   a key that isn't encrypted
#   half    a passphrase packet followed by one
#   public  a key file with a packet for a public key before it
#   between a key file's two packets with one for a public key between
#           them
#   marker  a legacy key after the packet that old versions of PGP began
#           with
#   text    the AES file with no check after a packet whose text reads
#           like gpg's listing of a passphrase packet
#   bare    a passphrase packet and nothing else
#   data    a legacy key without its passphrase packet
#   first   a legacy key with its passphrase packet after its data
#   two     the AES file with no check and a second passphrase packet,
#           one that names an old cipher, after its own
#   more    a key file with a second packet of data after it
#   after   a key file followed by a packet of a kind gpg has no name for
plain_key() {
    # shellcheck disable=SC2059
    printf "\\313\\$(printf '%03o' $((7 + ${#key})))b\\000\\000\\000\\000\\000%s\\n" "$key"
}
# made_of NAME...: print these packets one after another, to make up a
# file.  Only gpg's listing of such a file is read, so its data can be
# anything.
#   pass     a passphrase packet that names AES256, under the head
#            that gpg gives one (byte 0x8c)
#   data     encrypted data with an integrity check (packet 18)
#   newdata  encrypted data in gpg's newer form (packet 20): its four
#            bytes of settings and 47 more, as gpg calls a packet 20
#            of fewer than 19 bytes too short.  The 47 are the
#            character 0, which no gpg takes for the start of a
#            packet: some versions of gpg read on inside a packet 20
#            that they only list (see below)
#   olddata  encrypted data with no integrity check (packet 9)
#   public   a packet for a public key
#   marker   the packet that old versions of PGP began with
#   plain    a key that isn't encrypted
made_of() {
    local name
    for name in "$@"; do
        case $name in
            pass) printf '\214\015\004\011\003\002\241\242\243\244\245\246\247\250\140' ;;
            data) printf '\322\014\001\002\003\004\005\006\007\010\011\012\013\014' ;;
            newdata) printf '\324\063\001\011\002\020%047d' 0 ;;
            olddata) printf '\311\014\001\002\003\004\005\006\007\010\011\012\013\014' ;;
            public) printf '\301\015\003\001\002\003\004\005\006\007\010\001\000\010\377' ;;
            marker) printf '\312\003PGP' ;;
            plain) plain_key ;;
        esac
    done
}
# numbers_in FILE [GPG]: the numbers of the packets that gpg, or GPG,
# lists in FILE, with a space after each.
numbers_in() {
    "${2:-$real_gpg}" --batch --list-only --list-packets "$1" 2> /dev/null < /dev/null |
        sed -n 's/^# off=.* tag=\([0-9][0-9]*\).*/\1/p' | tr '\n' ' '
}
legacy_key "$tmp/legacy.gpg"
plain_key > "$tmp/config/ttp/foreign-plain.gpg"
{
    dd if="$tmp/config/ttp/nocheck.gpg" bs=1 count=15 2> /dev/null
    plain_key
} > "$tmp/config/ttp/foreign-half.gpg"
{
    # shellcheck disable=SC2059
    printf '\301\015\003\001\002\003\004\005\006\007\010\001\000\010\377'
    cat "$tmp/whole.gpg"
} > "$tmp/config/ttp/foreign-public.gpg"
{
    dd if="$tmp/whole.gpg" bs=1 count=15 2> /dev/null
    made_of public
    dd if="$tmp/whole.gpg" bs=1 skip=15 2> /dev/null
} > "$tmp/config/ttp/foreign-between.gpg"
{
    printf '\312\003PGP'
    cat "$tmp/legacy.gpg"
} > "$tmp/config/ttp/foreign-marker.gpg"
{
    printf '\375\076%s' ':symkey enc packet: version 4, cipher 3, aead 0, s2k 3, hash 2'
    cat "$tmp/config/ttp/nocheck.gpg"
} > "$tmp/config/ttp/foreign-text.gpg"
dd if="$tmp/legacy.gpg" bs=1 count=15 2> /dev/null > "$tmp/config/ttp/foreign-bare.gpg"
dd if="$tmp/legacy.gpg" bs=1 skip=15 2> /dev/null > "$tmp/config/ttp/foreign-data.gpg"
{
    dd if="$tmp/legacy.gpg" bs=1 skip=15 2> /dev/null
    dd if="$tmp/legacy.gpg" bs=1 count=15 2> /dev/null
} > "$tmp/config/ttp/foreign-first.gpg"
{
    dd if="$tmp/config/ttp/nocheck.gpg" bs=1 count=15 2> /dev/null
    # shellcheck disable=SC2059
    printf '\303\015\004\003\003\002\021\022\023\024\025\026\027\030\140'
    dd if="$tmp/config/ttp/nocheck.gpg" bs=1 skip=15 2> /dev/null
} > "$tmp/config/ttp/foreign-two.gpg"
{
    cat "$tmp/whole.gpg"
    # shellcheck disable=SC2059
    printf '\311\014\001\002\003\004\005\006\007\010\011\012\013\014'
} > "$tmp/config/ttp/foreign-more.gpg"
{
    cat "$tmp/whole.gpg"
    printf '\374\001x'
} > "$tmp/config/ttp/foreign-after.gpg"
# With the check waived, as it is for a legacy key, gpg would decrypt
# the file that has two passphrase packets: it goes by the first.
check "foreign key file (two): gpg would decrypt it" "$key" \
    "$(printf 'test-passphrase\n' | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase-fd 0 \
        --ignore-mdc-error -d "$tmp/config/ttp/foreign-two.gpg" 2> /dev/null)"
for name in plain half public between marker text bare data first two more after; do
    # Each is foreign for the packets its description names, in that
    # order: 1 is a packet for a public key, 3 a passphrase packet, 9
    # and 18 encrypted data, 10 the marker, 11 a key that isn't
    # encrypted and 61 a comment packet of gpg's own, whose text it
    # shows; gpg has no name for 60.
    case $name in
        plain) numbers="11 " ;;
        half) numbers="3 11 " ;;
        public) numbers="1 3 18 " ;;
        between) numbers="3 1 18 " ;;
        marker) numbers="10 3 9 " ;;
        text) numbers="61 3 9 " ;;
        bare) numbers="3 " ;;
        data) numbers="9 " ;;
        first) numbers="9 3 " ;;
        two) numbers="3 3 9 " ;;
        more) numbers="3 18 9 " ;;
        after) numbers="3 18 60 " ;;
    esac
    check "foreign key file ($name): the packets that gpg lists in it" "$numbers" \
        "$(numbers_in "$tmp/config/ttp/foreign-$name.gpg")"
    check_kind "foreign key file ($name): kind" foreign "$tmp/config/ttp/foreign-$name.gpg"
    for mode in -x -xv; do
        run $mode "foreign-$name"
        check "foreign key file ($name): $mode: exit status" 1 "$rc"
        check_contains "foreign key file ($name): $mode: says why, and what can be done" \
            "ttp: $tmp/config/ttp/foreign-$name.gpg isn't a key file as ttp or 'gpg -c' saves one, so ttp won't use it; if you trust the file, 'gpg -d' may show the key in it: move the file away, then save the key again with 'ttp -c'" "$out"
        # (The temporary directory's name may have digits in it.)
        case "${out//"$tmp"/}" in
            *[0-9][0-9][0-9][0-9][0-9][0-9]*|*otpauth*|*"that passphrase"*)
                fail "foreign key file ($name): $mode: printed a code or a URI, or blamed the passphrase" "$out"
                ;;
        esac
    done
done
# So is a file made up in any other way of such packets.  The first
# three here are made up as a key file is.  The others have a packet
# before the passphrase packet or in its place, a packet between it and
# the data, a packet after the data, or no data.  (Two of them gpg
# writes itself, to a key made with its defaults: "public pass newdata"
# for "gpg -c -e" and "public newdata" for "gpg -e".  It decrypts those
# with the private key, whatever passphrase it is given, where
# gpg-agent has that key to use.)  For each file, gpg must list the
# packets that it is made up of, so that it is foreign for what its
# name says and not for a packet that gpg makes nothing of.
for parts in "pass data" "pass newdata" "pass olddata" \
        "public pass newdata" "public pass olddata" \
        "public data" "public newdata" "public olddata" \
        "pass public data" "pass public newdata" "pass public olddata" \
        "pass marker data" "pass pass data" \
        "pass data data" "pass data newdata" "pass data plain" \
        "pass newdata newdata" "pass newdata data" "pass newdata plain" \
        "pass olddata olddata" "pass olddata data" "pass olddata plain" \
        "pass pass"; do
    case $parts in
        "pass data"|"pass newdata") want=old ;;
        "pass olddata") want=unchecked ;;
        *) want=foreign ;;
    esac
    numbers=
    for part in $parts; do
        case $part in
            pass) numbers+="3 " ;;
            data) numbers+="18 " ;;
            newdata) numbers+="20 " ;;
            olddata) numbers+="9 " ;;
            public) numbers+="1 " ;;
            marker) numbers+="10 " ;;
            plain) numbers+="11 " ;;
        esac
    done
    # shellcheck disable=SC2086
    made_of $parts > "$tmp/made.gpg"
    check "file made up of the packets $parts: gpg lists them as that" "$numbers" \
        "$(numbers_in "$tmp/made.gpg")"
    check_kind "file made up of the packets $parts: kind" "$want" "$tmp/made.gpg"
done
# -r can't upgrade one, so -l doesn't say to; and -r leaves it alone.
"$BASH" "$ttp" -l > /dev/null 2> "$tmp/stderr"
check "foreign key files: -l doesn't say to upgrade them" "" "$(cat "$tmp/stderr")"
cp "$tmp/config/ttp/foreign-plain.gpg" "$tmp/foreign.backup"
runt 'test-passphrase\n' -xr foreign-plain
check "foreign key file: -xr: exit status" 1 "$rc"
check "foreign key file: -xr: file left alone" same \
    "$(cmp -s "$tmp/foreign.backup" "$tmp/config/ttp/foreign-plain.gpg" && echo same || echo changed)"
rm -f "$tmp/config/ttp"/foreign-*.gpg
# When one is the newest key file, the one a new key's passphrase is
# checked against, it doesn't pass any passphrase as the right one: not
# a key that isn't encrypted, and not the two that gpg makes nothing of
# and calls a success, a passphrase packet alone and one that comes
# after data too short to hold anything.  gpg calls the second a
# success only when its gpg.conf sets neither cipher-algo nor
# s2k-digest-algo (and it has the IDEA cipher): with the tests' own,
# which sets both, gpg 2.4 stops at such a file whatever ttp makes of
# it.  So these use a gpg whose gpg.conf is empty; and as not every gpg
# need call that file a success even then, they also look for what ttp
# says of a file that it doesn't ask gpg to decrypt.
# gpg_with_conf DIR LINE...: make $tmp/DIR/gpg, a gpg whose gpg.conf
# holds these lines and no others.
gpg_with_conf() {
    local dir=$tmp/$1
    shift
    mkdir -p "$dir/home"
    chmod 700 "$dir/home"
    printf '%s\n' "$@" > "$dir/home/gpg.conf"
    cat > "$dir/gpg" <<EOF
#!/bin/sh
GNUPGHOME="$dir/home"
export GNUPGHOME
exec "$real_gpg" "\$@"
EOF
    chmod +x "$dir/gpg"
}
gpg_with_conf gpgplainbin
mkdir -p "$tmp/foreign"
cp "$tmp/whole.gpg" "$tmp/foreign/real.gpg"
touch -t 200001010000 "$tmp/foreign/real.gpg"
for name in plain bare short; do
    case $name in
        plain)
            plain_key
            ;;
        bare)
            dd if="$tmp/legacy.gpg" bs=1 count=15 2> /dev/null
            ;;
        short)
            # shellcheck disable=SC2059
            printf '\311\012\001\002\003\004\005\006\007\010\011\012'
            dd if="$tmp/legacy.gpg" bs=1 count=15 2> /dev/null
            ;;
    esac > "$tmp/foreign/planted.gpg"
    printf '%s\n' any-passphrase any-passphrase any-passphrase > "$tmp/answers"
    out=$(keydir=$tmp/foreign ttydev=$tmp/answers gpgcmd=$tmp/gpgplainbin/gpg main -xc new 2>&1 <<< "$key")
    check "-xc when the newest key file is foreign ($name): exit status" 1 "$?"
    check "-xc when the newest key file is foreign ($name): message" \
        "$prog: couldn't decrypt planted's key, your newest, to check the passphrase" \
        "$(printf '%s\n' "$out" | tail -n 1)"
    check_contains "-xc when the newest key file is foreign ($name): says that it is no key file" \
        "$prog: $tmp/foreign/planted.gpg isn't a key file as $prog or 'gpg -c' saves one, so $prog won't use it" "$out"
    check "-xc when the newest key file is foreign ($name): no key saved" no \
        "$(test -e "$tmp/foreign/new.gpg" && echo yes || echo no)"
    rm -f "$tmp/foreign/new.gpg" "$tmp/foreign/planted.gpg"
done
# Nor is gpg's word enough that the newest key file was decrypted: what
# came out of it must be a key, as wherever else a key file is opened.
# Here the passphrase is the right one, and what it was used for is not
# a key, and then nothing at all.
for name in note nothing; do
    case $name in
        note) echo "NOT!VALID" ;;
        nothing) : ;;
    esac | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase-fd 4 -c \
        -o "$tmp/foreign/planted.gpg" 4< <(printf 'test-passphrase\n')
    printf '%s\n' test-passphrase test-passphrase test-passphrase > "$tmp/answers"
    out=$(keydir=$tmp/foreign ttydev=$tmp/answers main -xc new 2>&1 <<< "$key")
    check "-xc when the newest key file holds no key ($name): exit status" 1 "$?"
    check_contains "-xc when the newest key file holds no key ($name): message" \
        "$prog: planted's key, your newest, isn't a valid key, so the passphrase can't be checked with it; to add keys, move $tmp/foreign/planted.gpg away" "$out"
    check "-xc when the newest key file holds no key ($name): asks once, and says nothing else" "1 1" \
        "$(printf '%s\n' "$out" | grep -c 'Passphrase: ') $(printf '%s\n' "$out" | grep -c "$prog: ")"
    check "-xc when the newest key file holds no key ($name): no key saved" no \
        "$(test -e "$tmp/foreign/new.gpg" && echo yes || echo no)"
    # What the message says to do gets past it: the passphrase is then
    # checked with the key that is the newest now.
    mv "$tmp/foreign/planted.gpg" "$tmp/planted.moved"
    out=$(keydir=$tmp/foreign ttydev=$tmp/answers main -xc new 2>&1 <<< "$key")
    check "-xc with that file moved away ($name): the key is saved" "0 yes" \
        "$? $(test -f "$tmp/foreign/new.gpg" && echo yes || echo no)"
    rm -f "$tmp/foreign/new.gpg" "$tmp/planted.moved"
done
# gpg can report success having decrypted nothing, whatever passphrase
# it was given, as it does of a passphrase packet alone.  A stand-in
# does that with every file: the real key file is then no proof of a
# passphrase either.  ttp doesn't go by how gpg ends alone: it has gpg
# write an account of what it does (to fd 6), and that must say that
# it decrypted the file, and that what it decrypted passed its
# integrity check.  When the stand-in says that as well, what came out
# is still not a key.
mkdir -p "$tmp/nullbin"
cat > "$tmp/nullbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        cat > /dev/null
        test ! -e "$tmp/null-says-decrypted" || printf '[GNUPG:] %s\n' DECRYPTION_OKAY GOODMDC >&6
        exit 0
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/nullbin/gpg"
printf '%s\n' any-passphrase any-passphrase any-passphrase > "$tmp/answers"
out=$(keydir=$tmp/foreign ttydev=$tmp/answers gpgcmd=$tmp/nullbin/gpg main -xc new 2>&1 <<< "$key")
check "-xc with a gpg that decrypts nothing and reports success: exit status" 1 "$?"
check_contains "-xc with a gpg that decrypts nothing and reports success: message" \
    "$prog: gpg didn't report that it decrypted $tmp/foreign/real.gpg with a passphrase, so $prog won't use what it printed" "$out"
check "-xc with a gpg that decrypts nothing and reports success: no key saved" no \
    "$(test -e "$tmp/foreign/new.gpg" && echo yes || echo no)"
# Trying again helps when a file was being changed.  With a gpg like this
# one it never will, and ttp says what that means.
check_contains "-xc with a gpg that decrypts nothing and reports success: what it means every time" \
    "if this happens every time, the gpg that $prog runs isn't reporting what it does (--status-fd), as GnuPG does" "$out"
: > "$tmp/null-says-decrypted"
printf '%s\n' any-passphrase any-passphrase any-passphrase > "$tmp/answers"
out=$(keydir=$tmp/foreign ttydev=$tmp/answers gpgcmd=$tmp/nullbin/gpg main -xc new 2>&1 <<< "$key")
check "-xc with a gpg that decrypts nothing and says that it decrypted: exit status" 1 "$?"
check_contains "-xc with a gpg that decrypts nothing and says that it decrypted: message" \
    "real's key, your newest, isn't a valid key, so the passphrase can't be checked with it" "$out"
check "-xc with a gpg that decrypts nothing and says that it decrypted: no key saved" no \
    "$(test -e "$tmp/foreign/new.gpg" && echo yes || echo no)"
rm -f "$tmp/null-says-decrypted"

# A key file is looked at before gpg is asked to decrypt it, and gpg
# reads it again: it may be another file by then.  The first stand-in
# decrypts $tmp/swapped.gpg whatever file it is given, as gpg would if
# that had been moved into the key file's place meanwhile.  It holds a
# key that isn't encrypted at all, which gpg prints, and ends well.
# The second answers as gpg does of a file encrypted to a public key
# whose private key it has: it prints a key and ends well, and its
# account names the public key (ENC_TO).  ttp uses neither key, with
# gpg asking for the passphrase or with ttp asking.
mkdir -p "$tmp/swapbin" "$tmp/saidbin"
cat > "$tmp/swapbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        count=\$#
        for arg in "\$@"; do
            shift
            count=\$((count - 1))
            test "\$count" -gt 0 || arg="$tmp/swapped.gpg"
            set -- "\$@" "\$arg"
        done
        ;;
esac
exec "$real_gpg" "\$@"
EOF
cat > "$tmp/saidbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        cat "$tmp/gpg-said" >&6
        echo "$key"
        exit 0
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/swapbin/gpg" "$tmp/saidbin/gpg"
plain_key > "$tmp/swapped.gpg"
check "the stand-in decrypts the other file" "$key" \
    "$("$tmp/swapbin/gpg" --batch -q -d "$tmp/config/ttp/demo.gpg" 2> /dev/null)"
# What gpg says of a key file that it decrypts with a passphrase, one
# line after another: that is taken, and gives a code.
said_well=('[GNUPG:] NEED_PASSPHRASE_SYM 9 3 10' '[GNUPG:] BEGIN_DECRYPTION' '[GNUPG:] DECRYPTION_INFO 2 9 0'
    '[GNUPG:] PLAINTEXT 62 0 ' '[GNUPG:] PLAINTEXT_LENGTH 17' '[GNUPG:] DECRYPTION_OKAY' '[GNUPG:] GOODMDC'
    '[GNUPG:] END_DECRYPTION')
printf '%s\n' "${said_well[@]}" > "$tmp/gpg-said"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -x demo 2>&1)
check "a gpg that prints a key and says that it decrypted the file: a code" "0 6" \
    "$? $(printf '%s\n' "$out" | tail -n 1 | tr -d '\n' | wc -c | tr -d ' ')"
# Not taken: the same with a public key named; nothing said at all; and
# gpg having printed something that stood in the file before the part it
# decrypted, or two things.  (An old gpg can be set to let those pass,
# with allow-multiple-messages, and what stood first would be used.)
for way in "gpg asks" "ttp asks"; do
    for what in "swapped for a file that isn't encrypted" "that gpg says was encrypted to a public key" \
        "that gpg says nothing of" "that gpg says had something before its encrypted part" \
        "that gpg says it printed two things from"; do
        case $what in
            swapped*) set -- "$tmp/swapbin/gpg" ;;
            *) set -- "$tmp/saidbin/gpg" ;;
        esac
        case $what in
            *"public key") printf '%s\n' '[GNUPG:] ENC_TO 0123456789ABCDEF 18 0' "${said_well[@]}" > "$tmp/gpg-said" ;;
            *"nothing of") : > "$tmp/gpg-said" ;;
            *"before its encrypted part") printf '%s\n' '[GNUPG:] PLAINTEXT 62 0 ' '[GNUPG:] PLAINTEXT_LENGTH 17' \
                '[GNUPG:] NEED_PASSPHRASE_SYM 9 3 10' '[GNUPG:] BEGIN_DECRYPTION' '[GNUPG:] DECRYPTION_INFO 2 9 0' \
                '[GNUPG:] DECRYPTION_OKAY' '[GNUPG:] GOODMDC' '[GNUPG:] END_DECRYPTION' > "$tmp/gpg-said" ;;
            *"two things from") printf '%s\n' "${said_well[@]}" '[GNUPG:] PLAINTEXT 62 0 ' \
                '[GNUPG:] PLAINTEXT_LENGTH 17' > "$tmp/gpg-said" ;;
        esac
        printf 'test-passphrase\n' > "$tmp/answers"
        case $way in
            "gpg asks") out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/nowhere/tty gpgcmd=$1 main -x demo 2>&1) ;;
            *) out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$1 main -n -x demo 2>&1) ;;
        esac
        check "a key file $what ($way): exit status" 1 "$?"
        check_contains "a key file $what ($way): message" \
            "$prog: gpg didn't report that it decrypted $tmp/config/ttp/demo.gpg with a passphrase, so $prog won't use what it printed" "$out"
        check "a key file $what ($way): no code" no \
            "$(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
        # Nor is the passphrase blamed, which would have -c ask for it again.
        check "a key file $what ($way): ends by saying that the key couldn't be decrypted" \
            "$prog: couldn't decrypt demo's key" "$(printf '%s\n' "$out" | tail -n 1)"
    done
done
# Nor is a key taken unless gpg says that what it decrypted passed its
# integrity check.  gpg fails a file whose check fails, but can be set
# to go on all the same (ignore-mdc-error in gpg.conf): until 2.5 it
# then prints what it decrypted, reports that it decrypted the file,
# and ends well.  What it doesn't report is that the check passed.
# First a stand-in says what gpg says then.
for way in "gpg asks" "ttp asks"; do
    printf '%s\n' "${said_well[@]}" | grep -v GOODMDC > "$tmp/gpg-said"
    printf 'test-passphrase\n' > "$tmp/answers"
    case $way in
        "gpg asks") out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/nowhere/tty gpgcmd=$tmp/saidbin/gpg main -x demo 2>&1) ;;
        *) out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -n -x demo 2>&1) ;;
    esac
    check "a key file that gpg doesn't say passed its integrity check ($way): exit status" 1 "$?"
    check "a key file that gpg doesn't say passed its integrity check ($way): says so, and that the key couldn't be decrypted" \
        "$prog: gpg didn't report that $tmp/config/ttp/demo.gpg passed its integrity check, so $prog won't use what it printed"$'\n'"$prog: couldn't decrypt demo's key" \
        "$(printf '%s\n' "$out" | tail -n 2)"
    check "a key file that gpg doesn't say passed its integrity check ($way): no code" no \
        "$(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
done
# Then the real gpg, set so, with the changed key file of an earlier
# test, from which it prints a key that isn't the one that was saved.
# (gpg 2.5 fails such a file however it is set.)
gpg_with_conf gpgignorebin ignore-mdc-error
mkdir -p "$tmp/passed"
cp "$tmp/changed.backup" "$tmp/passed/passed.gpg"
got=$(printf 'test-passphrase\n' | "$tmp/gpgignorebin/gpg" --batch --pinentry-mode loopback -q --passphrase-fd 0 \
    -d "$tmp/passed/passed.gpg" 2> /dev/null)
got="$? $got"
case $got in
    "0 "*) check "gpg with ignore-mdc-error in its gpg.conf prints the changed key, and ends well" \
        "0 ${key:0:25}X${key:26}" "$got" ;;
esac
printf 'test-passphrase\n' > "$tmp/answers"
out=$(noagent='' keydir=$tmp/passed ttydev=$tmp/answers gpgcmd=$tmp/gpgignorebin/gpg main -n -x passed 2>&1)
check "a changed key file, with ignore-mdc-error in gpg.conf: exit status" 1 "$?"
check "a changed key file, with ignore-mdc-error in gpg.conf: the key couldn't be decrypted" \
    "$prog: couldn't decrypt passed's key" "$(printf '%s\n' "$out" | tail -n 1)"
check "a changed key file, with ignore-mdc-error in gpg.conf: no code" no \
    "$(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
# Nor is the passphrase of a new key checked with it, or the key in
# it saved again.
printf '%s\n' test-passphrase test-passphrase test-passphrase > "$tmp/answers"
out=$(keydir=$tmp/passed ttydev=$tmp/answers gpgcmd=$tmp/gpgignorebin/gpg main -xc passednew 2>&1 <<< "$key")
check "-xc, the newest key file a changed one, with ignore-mdc-error in gpg.conf: nothing saved" "1 no" \
    "$? $(test -e "$tmp/passed/passednew.gpg" && echo yes || echo no)"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/passed ttydev=$tmp/answers gpgcmd=$tmp/gpgignorebin/gpg main -xr passed 2>&1)
check "-xr of a changed key file, with ignore-mdc-error in gpg.conf: left as it was" "1 same" \
    "$? $(cmp -s "$tmp/changed.backup" "$tmp/passed/passed.gpg" && echo same || echo changed)"
# What -c says then, with the stand-in, is what it says when gpg fails
# for a reason of its own.  Nothing is said of moving the file, as
# with BADMDC: gpg hasn't said that the file is at fault.
printf '%s\n' "${said_well[@]}" | grep -v GOODMDC > "$tmp/gpg-said"
printf '%s\n' test-passphrase test-passphrase test-passphrase > "$tmp/answers"
out=$(keydir=$tmp/passed ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -xc passednew 2>&1 <<< "$key")
check "-xc, the newest key file one that gpg doesn't say passed its integrity check: nothing saved" "1 no" \
    "$? $(test -e "$tmp/passed/passednew.gpg" && echo yes || echo no)"
check "-xc, the newest key file one that gpg doesn't say passed its integrity check: says so, and no advice to move the file" \
    "$prog: gpg didn't report that $tmp/passed/passed.gpg passed its integrity check, so $prog won't use what it printed"$'\n'"$prog: couldn't decrypt passed's key, your newest, to check the passphrase" \
    "$(printf '%s\n' "$out" | tail -n 2)"
# gpg before 2.2.8 went on by itself where data had no integrity check,
# under some ciphers (before 2.1.9, under any), and so does a later
# one that is set to go on (ignore-mdc-error).  The stand-in says what
# such a gpg says of the file with no check of an earlier test, which
# is under AES: ttp says of it what it says with a gpg that fails the
# file, and no more.
printf '%s\n' '[GNUPG:] NEED_PASSPHRASE_SYM 7 3 2' '[GNUPG:] BEGIN_DECRYPTION' '[GNUPG:] DECRYPTION_INFO 0 7' \
    '[GNUPG:] PLAINTEXT 62 0 ' '[GNUPG:] PLAINTEXT_LENGTH 33' '[GNUPG:] DECRYPTION_OKAY' '[GNUPG:] END_DECRYPTION' \
    > "$tmp/gpg-said"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -n -x nocheck 2>&1)
check "a file with no integrity check that gpg decrypts all the same: exit status" 1 "$?"
check "a file with no integrity check that gpg decrypts all the same: says why it isn't used, that the key couldn't be decrypted, and no more" \
    "$prog: $tmp/config/ttp/nocheck.gpg has no integrity check, so $prog won't use it; if you trust the file, 'gpg --ignore-mdc-error -d' shows the key in it: move the file away, then save the key again with '$prog -c'"$'\n'"$prog: couldn't decrypt nocheck's key" \
    "$(printf '%s\n' "$out" | grep "^$prog: ")"
check "a file with no integrity check that gpg decrypts all the same: no code" no \
    "$(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
# Nor does -c call such a file damaged when it is the newest: it has no
# check to fail, and ttp has said what can be done about it.
mkdir -p "$tmp/unch"
cp "$tmp/config/ttp/nocheck.gpg" "$tmp/unch/nocheck.gpg"
printf '%s\n' test-passphrase test-passphrase test-passphrase > "$tmp/answers"
out=$(keydir=$tmp/unch ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -xc new 2>&1 <<< "$key")
check "-xc, the newest key file one with no integrity check that gpg decrypts all the same: nothing saved" "1 no" \
    "$? $(test -e "$tmp/unch/new.gpg" && echo yes || echo no)"
check "-xc, the newest key file one with no integrity check that gpg decrypts all the same: says why it isn't used, and doesn't call it damaged" \
    "$prog: $tmp/unch/nocheck.gpg has no integrity check, so $prog won't use it; if you trust the file, 'gpg --ignore-mdc-error -d' shows the key in it: move the file away, then save the key again with '$prog -c'"$'\n'"$prog: couldn't decrypt nocheck's key, your newest, to check the passphrase" \
    "$(printf '%s\n' "$out" | grep "^$prog: ")"
# gpg's account is read a line at a time.  A line of it can end with
# the name that a file had when it was encrypted, which whoever made the
# file chose: the words within such a line are not gpg's.
for words in DECRYPTION_OKAY GOODMDC; do
    case $words in
        DECRYPTION_OKAY) set -- '[GNUPG:] PLAINTEXT 62 0 [GNUPG:] DECRYPTION_OKAY' '[GNUPG:] GOODMDC' ;;
        *) set -- '[GNUPG:] PLAINTEXT 62 0 [GNUPG:] GOODMDC' '[GNUPG:] DECRYPTION_OKAY' ;;
    esac
    printf '%s\n' "$@" > "$tmp/gpg-said"
    printf 'test-passphrase\n' > "$tmp/answers"
    out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -n -x demo 2>&1)
    check "a gpg whose account has $words inside another line: no code" "1 no" \
        "$? $(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
done
# The message shows the file's name as every other message does.
cp "$tmp/config/ttp/demo.gpg" "$tmp/config/ttp/"$'odd\033name.gpg'
: > "$tmp/gpg-said"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -n -x $'odd\033name' 2>&1)
check_contains "a key file that gpg says nothing of, under a name with a control character: shown as ?" \
    "gpg didn't report that it decrypted $tmp/config/ttp/odd?name.gpg with a passphrase" "$out"
check "a key file that gpg says nothing of, under a name with a control character: none reaches the terminal" no \
    "$(printf '%s\n' "$out" | grep -q $'\033' && echo yes || echo no)"
printf '%s\n' "${said_well[@]}" | grep -v GOODMDC > "$tmp/gpg-said"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -n -x $'odd\033name' 2>&1)
check_contains "a key file that gpg doesn't say passed its integrity check, under such a name: shown as ?" \
    "gpg didn't report that $tmp/config/ttp/odd?name.gpg passed its integrity check" "$out"
check "a key file that gpg doesn't say passed its integrity check, under such a name: none reaches the terminal" no \
    "$(printf '%s\n' "$out" | grep -q $'\033' && echo yes || echo no)"
rm -f "$tmp/config/ttp/"$'odd\033name.gpg'
# The same for the modes that check a passphrase with a key file, or
# save what they decrypt: none takes that key.
printf '%s\n' test-passphrase test-passphrase test-passphrase > "$tmp/answers"
out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/swapbin/gpg main -xc swapnew 2>&1 <<< "$key")
check "-xc, the newest key file swapped for a file that isn't encrypted: nothing saved" "1 no" \
    "$? $(test -e "$tmp/config/ttp/swapnew.gpg" && echo yes || echo no)"
cp "$tmp/config/ttp/demo.gpg" "$tmp/config/ttp/swapr.gpg"
cp "$tmp/config/ttp/swapr.gpg" "$tmp/swapr.before"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/swapbin/gpg main -xr swapr 2>&1)
check "-xr, the key file swapped for a file that isn't encrypted: left as it was" "1 same" \
    "$? $(cmp -s "$tmp/swapr.before" "$tmp/config/ttp/swapr.gpg" && echo same || echo changed)"
rm -f "$tmp/config/ttp/swapr.gpg" "$tmp/swapr.before" "$tmp/config/ttp/swapnew.gpg"
# gpg.conf can have gpg say more of what it does (verbose), and set
# twice it has gpg write its list of a file's packets among its
# messages, not where ttp reads it.  No key file's kind was known then:
# so not that a legacy key is one, which gpg has to be told to decrypt.
# ttp asks for the list with that setting off.
gpg_with_conf gpgverbosebin verbose verbose
mkdir -p "$tmp/verbose"
legacy_key "$tmp/verbose/legacy.gpg"
check "with verbose twice in gpg.conf: the kind of a key file is still found" "legacy old" \
    "$(gpgcmd=$tmp/gpgverbosebin/gpg key_kind "$tmp/verbose/legacy.gpg") $(gpgcmd=$tmp/gpgverbosebin/gpg key_kind "$tmp/whole.gpg")"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(noagent='' keydir=$tmp/verbose ttydev=$tmp/answers gpgcmd=$tmp/gpgverbosebin/gpg main -n -x legacy 2> /dev/null)
check "with verbose twice in gpg.conf: a legacy key still gives a code" "0 yes" \
    "$? $(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
# For a legacy key, gpg is told to go on without an integrity check.  If
# the file it then reads is one of today's, with a check that fails
# because the file was changed, gpg before 2.5 goes on all the same,
# and reports that it decrypted it.  It also says what it decrypted:
# first whether it had a check of that kind (2) or not (0), then the
# cipher, of which 1 to 4 are the old ones that a legacy key has, and
# newer versions a third number.  The first stand-in reads the changed
# key file of an earlier test in the legacy file's place; the second
# says what the test has it say.
legacy_key "$tmp/config/ttp/swaplegacy.gpg"
cp "$tmp/changed.backup" "$tmp/swapped.gpg"
check_contains "the stand-in reads a key file of today's in the legacy file's place" "[GNUPG:] DECRYPTION_INFO 2 " \
    "$(printf 'test-passphrase\n' | "$tmp/swapbin/gpg" --batch --pinentry-mode loopback -q --passphrase-fd 0 \
        --ignore-mdc-error --status-fd 1 -o "$tmp/swapped.out" --yes -d "$tmp/config/ttp/swaplegacy.gpg" 2> /dev/null)"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/swapbin/gpg main -n -x swaplegacy 2>&1)
check "a legacy key file swapped for a changed one of today's: exit status" 1 "$?"
# (gpg 2.5 fails here by itself, for all that it was told and reports.
# Either way ttp ends by saying that the key couldn't be decrypted.)
check "a legacy key file swapped for a changed one of today's: the key couldn't be decrypted" \
    "$prog: couldn't decrypt swaplegacy's key" "$(printf '%s\n' "$out" | tail -n 1)"
check "a legacy key file swapped for a changed one of today's: no code" no \
    "$(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
# said_of_legacy INFO: run ttp on the legacy key file with a gpg that
# says INFO of what it decrypted, and print how ttp ended and whether
# it gave a code.
said_of_legacy() {
    printf '%s\n' '[GNUPG:] BEGIN_DECRYPTION' "[GNUPG:] DECRYPTION_INFO $1" '[GNUPG:] PLAINTEXT 62 0 ' \
        '[GNUPG:] DECRYPTION_OKAY' '[GNUPG:] END_DECRYPTION' > "$tmp/gpg-said"
    printf 'test-passphrase\n' > "$tmp/answers"
    out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/saidbin/gpg main -n -x swaplegacy 2>&1)
    echo "$? $(printf '%s\n' "$out" | grep -c '^[0-9]\{6\}$')"
}
check "a legacy key file that gpg says had an integrity check: no code" "1 0" "$(said_of_legacy "2 9 0")"
check "a legacy key file that gpg says had an integrity check, and an old cipher: no code" "1 0" \
    "$(said_of_legacy "2 3 0")"
check "a legacy key file that gpg says was in its newer form: no code" "1 0" "$(said_of_legacy "0 9 2")"
check "a legacy key file that gpg says had no check, and a cipher of today's: no code" "1 0" "$(said_of_legacy "0 9 0")"
check "a legacy key file that gpg says had no check, and an old cipher: a code" "0 1" "$(said_of_legacy "0 3 0")"
check "a legacy key file that an older gpg says the same of, in two numbers: a code" "0 1" "$(said_of_legacy "0 3")"
check "a legacy key file that gpg says had no check, and a cipher with two digits: no code" "1 0" \
    "$(said_of_legacy "0 30 0")"
rm -f "$tmp/config/ttp/swaplegacy.gpg" "$tmp/swapped.out"
# The two messages that name a key file show its name without control
# characters, as every other message does: here a foreign file and one
# with no integrity check, each the newest under such a name.
mkdir -p "$tmp/fnames"
for name in foreign nocheck; do
    case $name in
        foreign) plain_key ;;
        nocheck) cat "$tmp/config/ttp/nocheck.gpg" ;;
    esac > "$tmp/fnames/"$'evil\033[2J.gpg'
    printf '%s\n' test-passphrase > "$tmp/answers"
    out=$(keydir=$tmp/fnames ttydev=$tmp/answers main -xc new 2>&1 <<< "$key")
    case $name in
        foreign) want="evil?[2J.gpg isn't a key file as" ;;
        nocheck) want="evil?[2J.gpg has no integrity check" ;;
    esac
    check_contains "key file with a control character in its name ($name): the message" "$want" "$out"
    case "$out" in
        *$'\033'*) fail "key file with a control character in its name ($name): it reached the terminal" "$out" ;;
    esac
done
rm -f "$tmp/config/ttp/nocheck.gpg"

# Nor is a file legacy that names an old cipher but has an integrity
# check; gpg has written those since 2.2.8.  This one, CAST5 under the
# test passphrase, had a bit changed after it was saved, in the last
# character of the key.  Taken for a legacy key, it would be decrypted
# with the failure of its check passed over, and give codes.
# shellcheck disable=SC2059
printf '\214\015\004\003\003\002\242\217\175\210\334\256\174\372\140\322\112\001\375\313\057\030\246\024\120\335\170\310\120\176\063\264\330\353\304\255\336\353\137\322\103\014\354\012\264\307\071\076\263\031\233\213\045\351\044\147\127\376\373\017\106\245\155\274\375\232\373\007\032\004\103\176\167\145\030\210\210\344\115\040\263\161\150\015\163\250\302\330\103\326\324' \
    > "$tmp/config/ttp/cast5.gpg"
check_kind "changed file with an old cipher and an integrity check: not a legacy key" old \
    "$tmp/config/ttp/cast5.gpg"
run -x cast5
check "changed file with an old cipher and an integrity check: exit status" 1 "$rc"
check_contains "changed file with an old cipher and an integrity check: gpg's reason" \
    "encrypted message has been manipulated" "$out"
check "changed file with an old cipher and an integrity check, listed as gpg 2.5 lists it: not a legacy key" old \
    "$(gpgcmd=$tmp/gpg25bin/gpg key_kind "$tmp/config/ttp/cast5.gpg")"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/gpg25bin/gpg main -x cast5 2>&1)
check "changed file with an old cipher and an integrity check, listed as gpg 2.5 lists it: exit status" 1 $?
check_contains "changed file with an old cipher and an integrity check, listed as gpg 2.5 lists it: gpg's reason" \
    "encrypted message has been manipulated" "$out"
# gpg's listing has changed before.  Should a gpg leave out the lines
# that give the packets' numbers, which is how a file is seen to have no
# integrity check, no file is taken for a legacy key: not this one,
# which has a check, and not a real one, which then can't be read until
# ttp knows that gpg.
gpg_listing_without gpgbarebin '^# off='
check "changed file with an old cipher and an integrity check, listed without packet numbers: not a legacy key" old \
    "$(gpgcmd=$tmp/gpgbarebin/gpg key_kind "$tmp/config/ttp/cast5.gpg")"
legacy_key "$tmp/legacy.gpg"
check "legacy key, listed without packet numbers: not taken for one" old \
    "$(gpgcmd=$tmp/gpgbarebin/gpg key_kind "$tmp/legacy.gpg")"
# A key file is still a key file to such a gpg, and gives its code.
check "current key, listed without packet numbers: kind" current \
    "$(gpgcmd=$tmp/gpgbarebin/gpg key_kind "$tmp/config/ttp/demo.gpg")"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/gpgbarebin/gpg main -x demo 2>&1)
check "current key, listed without packet numbers: gives a code" "0 6" \
    "$? $(printf '%s\n' "$out" | quiet | tail -n 1 | tr -d '\n' | wc -c | tr -d ' ')"
# Nor does it become a legacy key by having a packet with no integrity
# check added after the one that has it: it is then not a key file.
# shellcheck disable=SC2059
printf '\311\014\001\002\003\004\005\006\007\010\011\012\013\014' >> "$tmp/config/ttp/cast5.gpg"
check_kind "the same file with a packet that has no integrity check added: not a legacy key" foreign \
    "$tmp/config/ttp/cast5.gpg"
run -x cast5
check "the same file with a packet that has no integrity check added: exit status" 1 "$rc"
rm -f "$tmp/config/ttp/cast5.gpg"

# A key file in gpg's newer form (OCB), which gpg 2.3 and later can
# write when told to.  Its data packet is neither of the two above, and
# has an integrity check of its own: such a key is used like any other.
if printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback --passphrase test-passphrase \
        -q --force-ocb -c -o "$tmp/config/ttp/ocb.gpg" 2> /dev/null; then
    check_kind "key file in gpg's newer form: kind" old "$tmp/config/ttp/ocb.gpg"
    run -x ocb
    check "key file in gpg's newer form: gives a code" "0 6" \
        "$rc $(printf '%s\n' "$out" | tail -n 1 | tr -d '\n' | wc -c | tr -d ' ')"
    runt 'test-passphrase\n' -xr ocb
    check_kind "key file in gpg's newer form: -xr makes it current" current "$tmp/config/ttp/ocb.gpg"
    newer_form=yes
else
    echo "  (this gpg can't write its newer form; skipping the tests of such a key file)"
    newer_form=
fi
rm -f "$tmp/config/ttp/ocb.gpg"
# Not every gpg that reads such a key file can write one: the 2.2
# releases from 2.2.21 on can't.  So here is one that gpg 2.4.4 saved,
# with ttp's settings: the RFC key again, under the test passphrase.
# With a gpg that decrypts it, ttp uses it like any other key; with one
# that doesn't, ttp shows no key.
printf '\214\115\005\011\002\003\012\116\064\207\067\255\002\204\076\377\352\066\300\061\317\021\061\122\105\235\276\037\346\036\021\051\151\166\044\023\334\055\347\326\071\006\246\245\226\024\176\112\010\101\165\354\362\026\055\140\256\017\104\004\164\272\264\050\227\007\367\014\042\132\263\116\345\307\024\244\265\135\227\324\122\001\011\002\020\241\227\114\374\222\205\157\203\001\175\137\007\243\221\347\030\143\363\266\045\221\156\012\203\072\125\236\275\242\010\030\315\307\365\033\300\362\306\223\337\070\100\307\102\303\211\322\372\362\302\134\025\356\324\234\033\363\216\242\201\162\204\004\110\112\232\334\116\026\204\347\112\137\340\233\317\023\126' \
    > "$tmp/config/ttp/saved-ocb.gpg"
if test "$(printf 'test-passphrase\n' | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase-fd 0 \
        -d "$tmp/config/ttp/saved-ocb.gpg" 2> /dev/null)" = "$key"; then
    check_kind "saved key file in gpg's newer form: kind" current "$tmp/config/ttp/saved-ocb.gpg"
    run -xv saved-ocb
    check "saved key file in gpg's newer form: -xv shows the key" \
        "0 otpauth://totp/saved-ocb?secret=$key&issuer=saved-ocb" "$rc $(printf '%s\n' "$out" | grep otpauth)"
    runt 'wrong-passphrase\n' -n -xv saved-ocb
    check "saved key file in gpg's newer form, wrong passphrase: shows no key" "1 no" \
        "$rc $(printf '%s\n' "$out" | grep -q otpauth && echo yes || echo no)"
    runt 'test-passphrase\n' -xr saved-ocb
    check "saved key file in gpg's newer form: -xr: exit status" 0 "$rc"
    check_kind "saved key file in gpg's newer form: -xr: still current" current "$tmp/config/ttp/saved-ocb.gpg"
    run -xv saved-ocb
    check "saved key file in gpg's newer form: -xr: same key" \
        "0 otpauth://totp/saved-ocb?secret=$key&issuer=saved-ocb" "$rc $(printf '%s\n' "$out" | grep otpauth)"
else
    run -xv saved-ocb
    check "saved key file in gpg's newer form, with a gpg that can't read it: shows no key" "1 no" \
        "$rc $(printf '%s\n' "$out" | grep -q otpauth && echo yes || echo no)"
fi
rm -f "$tmp/config/ttp/saved-ocb.gpg"
# Some versions of gpg (2.2.21 to 2.2.27 at least, and 2.3.0 to 2.3.2)
# can decrypt such a key file, but don't pass over its data when they
# only list the file: they read on inside the data, and list what they
# make of that as more packets.  Nothing comes after a packet that ends
# where the file ends, so where a packet 20 follows the passphrase
# packet and ends the file, ttp reads the listing no further.
#
# A stand-in has this gpg list a file as those versions do.  It gives
# gpg a copy of the file in which the length of the first packet 20 is
# four, the bytes of its settings, so that gpg reads on after them, and
# it puts the real length back in the listing.
mkdir -p "$tmp/gpg22listbin"
cat > "$tmp/gpg22listbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" --list-packets "*)
        for file do :; done
        found=\$("$real_gpg" --batch --list-only --list-packets "\$file" 2> /dev/null |
            sed -n 's/^# off=\\([0-9]*\\) ctb=d4 tag=20 hlen=2 plen=\\([0-9]*\\) new-ctb\$/\\1 \\2/p' |
            sed -n 1p)
        if test -n "\$found"; then
            at=\${found% *}
            length=\${found#* }
            {
                dd if="\$file" bs=1 count=\$((at + 1)) 2> /dev/null
                printf '\\004'
                dd if="\$file" bs=1 skip=\$((at + 2)) 2> /dev/null
            } > "$tmp/gpg22listbin/cut.gpg"
            "$real_gpg" --batch --list-only --list-packets "$tmp/gpg22listbin/cut.gpg" 2> /dev/null |
                sed "s/^\\(# off=\$at ctb=d4 tag=20 hlen=2 plen=\\)4 /\\1\$length /"
            exit 0
        fi
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/gpg22listbin/gpg"
# First a file made up by hand, so that what gpg makes of its data is
# known: the data is its four bytes of settings, a second passphrase
# packet, and a key that isn't encrypted.  The file is 68 bytes: 15 of
# its own passphrase packet, a head of 2, and 51.  ttp counts them, so
# among them are the bytes that bash's read doesn't take as they come:
# a null byte, a newline, a backslash, and the two that bash marks text
# of its own with.
# newer_made [own]: print that file.  Its own passphrase packet has
# weaker settings than ttp's and the one in its data has ttp's; with
# "own" it is the other way round.
newer_made() {
    if test "$1" = own; then
        printf '\214\015\004\011\003\012\241\242\243\244\245\246\247\250\377'
        printf '\324\063\001\011\002\020'
        printf '\303\015\004\011\003\002\261\262\263\264\265\266\267\270\140'
    else
        made_of pass
        printf '\324\063\001\011\002\020'
        printf '\303\015\004\011\003\012\261\262\263\264\265\266\267\270\377'
    fi
    printf '\313\036b\000\000\000\000\000\000\012\134\001\177\377%018d' 0
}
newer_made > "$tmp/made.gpg"
check_kind "made-up key file in gpg's newer form: kind" old "$tmp/made.gpg"
check "the same, listed as gpg 2.2 lists it: two more packets" "3 20 3 11 " \
    "$(numbers_in "$tmp/made.gpg" "$tmp/gpg22listbin/gpg")"
# What is listed after the packet isn't taken for the file's settings:
# those would make a current key of this file.  And the file's own
# settings are kept: without them, the second file would be an old key.
check "the same, listed as gpg 2.2 lists it: a key file, not with the settings listed after it" old \
    "$(gpgcmd=$tmp/gpg22listbin/gpg key_kind "$tmp/made.gpg")"
newer_made own > "$tmp/made.gpg"
check_kind "made-up key file in gpg's newer form, with ttp's own settings: kind" current "$tmp/made.gpg"
check "the same, listed as gpg 2.2 lists it: a key file, with its own settings" "3 20 3 11  current" \
    "$(numbers_in "$tmp/made.gpg" "$tmp/gpg22listbin/gpg") $(gpgcmd=$tmp/gpg22listbin/gpg key_kind "$tmp/made.gpg")"
{
    newer_made
    printf x
} > "$tmp/made.gpg"
check "the first made-up file with a byte after it, listed as gpg 2.2 lists it: foreign" foreign \
    "$(gpgcmd=$tmp/gpg22listbin/gpg key_kind "$tmp/made.gpg")"
# Only a file's second packet is looked at.  A file can hold thousands
# of packets, and counting its bytes for each would take a minute: this
# one has three packet 20s, and ttp looks once.  (bash shows each
# command that it runs here, among them each call of packet_ends_file;
# how it shows them is set here, whatever the environment says.)
made_of pass newdata newdata newdata > "$tmp/made.gpg"
check "a file with several packet 20s: only the first is looked at" "1 foreign" \
    "$( (PS4='+ '; unset BASH_XTRACEFD; set -x; key_kind "$tmp/made.gpg" > /dev/null) 2>&1 |
        grep -c ' packet_ends_file ') $(key_kind "$tmp/made.gpg")"
# The rest can't be had from a gpg here, so a second stand-in gives
# listings that are written out.
# gpg_listing DIR: make $tmp/DIR/gpg, a gpg that gives what is on stdin
# now as its listing of any file's packets.
gpg_listing() {
    mkdir -p "$tmp/$1"
    cat > "$tmp/$1/listing"
    cat > "$tmp/$1/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" --list-packets "*)
        cat "$tmp/$1/listing"
        exit 0
        ;;
esac
exec "$real_gpg" "\$@"
EOF
    chmod +x "$tmp/$1/gpg"
}
# reading_on AT HEAD LENGTH [NUMBER]: a listing of a passphrase packet
# and then a packet 20 (or NUMBER) that starts at byte AT, with a head
# of HEAD bytes and LENGTH bytes after it; and then of two packets that
# start inside it, as in the made-up file.
reading_on() {
    printf '%s\n' \
        "# off=0 ctb=8c tag=3 hlen=2 plen=13" \
        ":symkey enc packet: version 4, cipher 9, aead 0, s2k 3, hash 2" \
        $'\tsalt A1A2A3A4A5A6A7A8, count 65536 (96)' \
        "# off=$1 ctb=d4 tag=${4:-20} hlen=$2 plen=$3 new-ctb"
    if test "${4:-20}" = 20; then
        printf '%s\n' ":aead encrypted packet: cipher=9 aead=2 cb=16" $'\t'"length: $3"
    else
        printf '%s\n' ":encrypted data packet:" $'\t'"length: $3" $'\tmdc_method: 2'
    fi
    printf '%s\n' \
        "# off=$(($1 + $2 + 4)) ctb=c3 tag=3 hlen=2 plen=13 new-ctb" \
        ":symkey enc packet: version 4, cipher 9, aead 0, s2k 3, hash 10" \
        $'\tsalt B1B2B3B4B5B6B7B8, count 65011712 (255)' \
        "# off=$(($1 + $2 + 19)) ctb=cb tag=11 hlen=2 plen=30 new-ctb" \
        ":literal data packet:" \
        $'\tmode b (62), created 0, name="",' \
        $'\traw data: 24 bytes'
}
# listed_kind: what ttp makes of $tmp/made.gpg with that gpg.
listed_kind() {
    gpgcmd=$tmp/gpglistbin/gpg key_kind "$tmp/made.gpg"
}
# The listing that the first stand-in gave of the made-up file is the
# one written out here.
newer_made > "$tmp/made.gpg"
reading_on 15 2 51 | gpg_listing gpglistbin
check "the made-up file's listing, written out: as gpg 2.2 would list it" \
    "$("$tmp/gpg22listbin/gpg" --batch --list-only --list-packets "$tmp/made.gpg" | grep '^# off=')" \
    "$("$tmp/gpglistbin/gpg" --batch --list-only --list-packets "$tmp/made.gpg" | grep '^# off=')"
check "the made-up file's listing, written out: a key file" old "$(listed_kind)"
# A packet 20 that is said to end past the end of the file.
reading_on 15 2 52 | gpg_listing gpglistbin
check "the same file, listed with a packet 20 that is a byte longer than the file has: foreign" \
    foreign "$(listed_kind)"
# gpg passes over the data of the older packets, so nothing after one
# of those is left out.
made_of pass data > "$tmp/made.gpg"
reading_on 15 2 12 18 | gpg_listing gpglistbin
check "a listing that went on like that after a packet 18: foreign" foreign "$(listed_kind)"
# The places that gpg lists are places in the file only where gpg reads
# the file as it is.  Of an armored file it lists what is inside the
# armor, and a packet 20 in there can be given a length that would end
# it just where the armored file ends, with more inside it.  So ttp
# looks only at a file that begins as gpg begins a key file.  This one
# begins as armor does, and has the 68 bytes of the first listing.
printf -- '-----BEGIN PGP MESSAGE-----\n\n%038d\n' 0 > "$tmp/made.gpg"
reading_on 15 2 51 | gpg_listing gpglistbin
check "the first listing, of a file of that size that begins as armor does: foreign" "68 foreign" \
    "$(wc -c < "$tmp/made.gpg" | tr -d ' ') $(listed_kind)"
# ttp doesn't count the bytes of a file that is far too long for a key.
{
    made_of pass
    printf '%010005d' 0
} > "$tmp/made.gpg"
reading_on 15 6 9999 | gpg_listing gpglistbin
check "a packet 20 of 9999 bytes, in a listing that reads on: a key file" old "$(listed_kind)"
{
    made_of pass
    printf '%010006d' 0
} > "$tmp/made.gpg"
reading_on 15 6 10000 | gpg_listing gpglistbin
check "a packet 20 of 10000 bytes, in a listing that reads on: not looked at" foreign "$(listed_kind)"
# And a real key file.  What gpg makes of its data differs from file to
# file, and of about one file in thirty it makes nothing: a file of
# which more than its two packets are listed is looked for.
if test -n "$newer_form"; then
    numbers=
    for try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        rm -f "$tmp/config/ttp/ocb.gpg"
        printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback --passphrase test-passphrase \
            -q --force-ocb -c -o "$tmp/config/ttp/ocb.gpg" 2> /dev/null
        numbers=$(numbers_in "$tmp/config/ttp/ocb.gpg" "$tmp/gpg22listbin/gpg")
        case $numbers in
            "3 20 "?*) break ;;
        esac
    done
    case $numbers in
        "3 20 "?*) listed="more" ;;
        *) listed="no, after $try files: $numbers" ;;
    esac
    check "key file in gpg's newer form, listed as gpg 2.2 lists it: more than its two packets are listed" more \
        "$listed"
    check "key file in gpg's newer form, listed as gpg 2.2 lists it: kind" old \
        "$(gpgcmd=$tmp/gpg22listbin/gpg key_kind "$tmp/config/ttp/ocb.gpg")"
    printf 'test-passphrase\n' > "$tmp/answers"
    out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/gpg22listbin/gpg main -x ocb 2>&1)
    check "key file in gpg's newer form, listed as gpg 2.2 lists it: gives a code" "0 6" \
        "$? $(printf '%s\n' "$out" | tail -n 1 | tr -d '\n' | wc -c | tr -d ' ')"
    rm -f "$tmp/config/ttp/ocb.gpg"
fi

# A setting in gpg.conf can have gpg save a key with no integrity check,
# whatever ttp asks for: ttp would not open that key again, so it is not
# kept.  First a stand-in gpg, which writes another file in place of an
# encrypted key: one with no integrity check, then a foreign one.
mkdir -p "$tmp/badencbin"
# gpg_saving FILE: make $tmp/badencbin/gpg, a gpg that saves FILE in
# place of the key it is given to encrypt.
gpg_saving() {
    cat > "$tmp/badencbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -c "*)
        cat > /dev/null
        while test \$# -gt 1; do
            test "\$1" != -o || cat "$1" > "\$2"
            shift
        done
        exit 0
        ;;
esac
exec "$real_gpg" "\$@"
EOF
    chmod +x "$tmp/badencbin/gpg"
}
made_of pass olddata > "$tmp/bad-nocheck"
plain_key > "$tmp/bad-foreign"
cp "$tmp/config/ttp/demo.gpg" "$tmp/demo.backup"
for name in nocheck foreign; do
    gpg_saving "$tmp/bad-$name"
    for mode in -xc -xr; do
        case $mode in
            -xc) target=unsaved ;;
            -xr) target=demo ;;
        esac
        printf 'test-passphrase\n' > "$tmp/answers"
        out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/badencbin/gpg main $mode "$target" 2>&1 <<< "$key")
        check "$mode when gpg saves a key that ttp wouldn't open ($name): exit status" 1 "$?"
        check_contains "$mode when gpg saves a key that ttp wouldn't open ($name): message" \
            "gpg didn't save the key in a form that $prog opens, so it isn't kept; a setting in gpg.conf can be the cause, such as rfc2440" "$out"
        # shellcheck disable=SC2012
        check "$mode when gpg saves a key that ttp wouldn't open ($name): keys are as they were, and nothing is left behind" \
            "same demo.gpg" \
            "$(cmp -s "$tmp/demo.backup" "$tmp/config/ttp/demo.gpg" && echo same || echo changed) $(ls -A "$tmp/config/ttp" | tr '\n' ' ' | sed 's/ $//')"
    done
done
# Then the real gpg, with rfc2440 in its gpg.conf.  Whatever this gpg
# makes of that, a key that ttp saves is one that it opens.  (Two checks
# are made either way, so that the count of checks doesn't depend on it.)
gpg_with_conf gpg2440bin rfc2440
mkdir -p "$tmp/keys2440"
printf '%s\n' test-passphrase test-passphrase > "$tmp/answers"
out=$(keydir=$tmp/keys2440 ttydev=$tmp/answers gpgcmd=$tmp/gpg2440bin/gpg main -xc demo 2>&1 <<< "$key")
if test $? -eq 0; then
    want=demo.gpg
    printf 'test-passphrase\n' > "$tmp/answers"
    out=$(keydir=$tmp/keys2440 ttydev=$tmp/answers gpgcmd=$tmp/gpg2440bin/gpg main -x demo 2>&1)
    check "-xc with rfc2440 in gpg.conf: the key that was saved opens" "0 6" \
        "$? $(printf '%s\n' "$out" | quiet | tail -n 1 | tr -d '\n' | wc -c | tr -d ' ')"
else
    want=
    check_contains "-xc with rfc2440 in gpg.conf: says why no key was saved" \
        "gpg didn't save the key in a form that $prog opens, so it isn't kept" "$out"
fi
# shellcheck disable=SC2012
check "-xc with rfc2440 in gpg.conf: nothing else is left behind" "$want" "$(ls -A "$tmp/keys2440")"
# A key that gpg saved is kept whenever ttp would open it again: also
# when this gpg's listing doesn't show that it was saved with the
# current settings, or shows nothing at all.
for name in old none; do
    case $name in
        old) gpg_listing_without "gpg${name}bin" 'count 65011712' ;;
        none) gpg_listing_without "gpg${name}bin" '.' ;;
    esac
    printf 'test-passphrase\n' > "$tmp/answers"
    out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/gpg${name}bin/gpg main -xc kept 2>&1 <<< "$key")
    check "-xc with a gpg whose listing doesn't show a key's settings ($name): the key is kept" "0 ${name#none}" \
        "$? $(gpgcmd=$tmp/gpg${name}bin/gpg key_kind "$tmp/config/ttp/kept.gpg")"
    check_kind "-xc with a gpg whose listing doesn't show a key's settings ($name): the key is a current one" \
        current "$tmp/config/ttp/kept.gpg"
    rm -f "$tmp/config/ttp/kept.gpg"
done
# So is a legacy key, which ttp opens too.  No gpg saves one when asked
# for what ttp asks for, so the stand-in above does.
gpg_saving "$tmp/legacy.gpg"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/badencbin/gpg main -xc kept 2>&1 <<< "$key")
check "-xc when gpg saves a legacy key: the key is kept" "0 legacy" "$? $(key_kind "$tmp/config/ttp/kept.gpg")"
rm -f "$tmp/config/ttp/kept.gpg"

# Where a key is saved, what ttp prints is what it has done, and what
# -c and -C say to enter.  Its other questions go to the terminal (to
# stderr here, where there is none), whatever else it has to say goes
# to stderr, and the codes that it works out to see whether a key is a
# valid one go nowhere.  The tests above read the two together; here
# they are apart.
mkdir -p "$tmp/apart"
cp "$tmp/config/ttp/demo.gpg" "$tmp/apart/first.gpg"
touch -t 200001010000 "$tmp/apart/first.gpg"
# apart GPG ANSWERS ARGS...: run ttp with $tmp/apart as its key
# directory and GPG as its gpg, typing ANSWERS (with \n escapes) at its
# prompts.  Print its exit status and what it printed; and after that
# any line of digits alone that it wrote to stderr, as a code would be:
# none belongs there either.
apart() {
    local gpg=$1 printed status
    printf '%b' "$2" > "$tmp/answers"
    shift 2
    printed=$(keydir=$tmp/apart ttydev=$tmp/answers gpgcmd=$gpg main "$@" 2> "$tmp/stderr")
    status=$?
    printf '%s %s\n' "$status" "$printed"
    sed -n 's/^[0-9][0-9]*$/and on stderr: &/p' "$tmp/stderr"
}
question="Enter Base32-encoded authenticator key: "
check "-xc with a key there already: prints its question and no more" "0 $question" \
    "$(apart "$real_gpg" 'test-passphrase\n' -xc second <<< "$key")"
rm -f "$tmp/apart/second.gpg"
echo "NOT!VALID" | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase-fd 4 -c \
    -o "$tmp/apart/planted.gpg" 4< <(printf 'test-passphrase\n')
check "-xc when the newest key file holds no key: prints its question and no more" "1 $question" \
    "$(apart "$real_gpg" 'test-passphrase\n' -xc second <<< "$key")"
echo "not a key" > "$tmp/apart/planted.gpg"
check "-xc when the newest key file is one that ttp won't use: prints its question and no more" "1 $question" \
    "$(apart "$real_gpg" 'test-passphrase\n' -xc second <<< "$key")"
cp "$tmp/changed.moved" "$tmp/apart/planted.gpg"
check "-xc when the newest key file fails its integrity check: prints its question and no more" "1 $question" \
    "$(apart "$real_gpg" 'test-passphrase\n' -xc second <<< "$key")"
rm -f "$tmp/apart/planted.gpg"
check "-xc when gpg can't decrypt the newest key file: prints its question and no more" "1 $question" \
    "$(apart "$tmp/brokenbin/gpg" 'test-passphrase\n' -xc second <<< "$key")"
gpg_saving "$tmp/bad-nocheck"
check "-xc when gpg saves a key that ttp wouldn't open: prints its question and no more" "1 $question" \
    "$(apart "$tmp/badencbin/gpg" 'test-passphrase\n' -xc second <<< "$key")"
check "-xC: prints what it imported and no more" "0 Imported imp." \
    "$(apart "$real_gpg" '\ntest-passphrase\n' -xC <<< "otpauth://totp/imp?secret=$key")"
rm -f "$tmp/apart/imp.gpg"
check "-xr: prints what it did and no more" "0 Re-encrypted first's key." \
    "$(apart "$real_gpg" 'test-passphrase\n' -xr first)"
check "-xR: prints what it did and no more" "0 Re-encrypted 1 of 1 keys." \
    "$(apart "$real_gpg" 'test-passphrase\ntest-passphrase\ntest-passphrase\n' -xR)"

# A file that isn't a key at all: the passphrase is not what's wrong.
echo "not a key" > "$tmp/config/ttp/junk.gpg"
for mode in -x -xv -xr; do
    run $mode junk
    check "$mode with a file that isn't a key: exit status" 1 "$rc"
    check_contains "$mode with a file that isn't a key: gpg's reason" "no valid OpenPGP data" "$out"
    check_contains "$mode with a file that isn't a key: message" "ttp: couldn't decrypt junk's key" "$out"
    check "$mode with a file that isn't a key: the passphrase isn't blamed" no \
        "$(printf '%s\n' "$out" | grep -q 'that passphrase' && echo yes || echo no)"
    check "$mode with a file that isn't a key: nor a missing integrity check" no \
        "$(printf '%s\n' "$out" | grep -q 'integrity check' && echo yes || echo no)"
done
check "-xr with a file that isn't a key: file left alone" "not a key" "$(cat "$tmp/config/ttp/junk.gpg")"
rm -f "$tmp/config/ttp/junk.gpg"

# A key file that decrypts, but not to a key.
printf 'NOT!VALID\n' | "$real_gpg" --batch --pinentry-mode loopback -q \
    --passphrase-fd 4 -c -o "$tmp/config/ttp/invalid.gpg" 4< <(printf 'test-passphrase\n')
for mode in -x -xv; do
    run $mode invalid
    check "$mode with a stored key that isn't valid: exit status" 1 "$rc"
    check_contains "$mode with a stored key that isn't valid: message" "bad key" "$out"
    check "$mode with a stored key that isn't valid: nothing else is printed" 1 \
        "$(printf '%s\n' "$out" | grep -c -v 'older encryption')"
done
rm -f "$tmp/config/ttp/invalid.gpg"

# ttp is stopped while it saves a key: this gpg writes the new file,
# then sends its parent, which is ttp, the signal.  The file it was
# writing must not be left behind, nor take the key's name.
mkdir -p "$tmp/killbin"
cat > "$tmp/killbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -c "*)
        "$real_gpg" "\$@"
        kill -TERM \$PPID
        sleep 2
        exit 0
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/killbin/gpg"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/killbin/gpg main -xc stopped 2>&1 <<< "$key")
check "-xc stopped by a signal while saving: killed by it" 143 "$?"
# ls is the plain way to list hidden files too.
# shellcheck disable=SC2012
check "-xc stopped by a signal while saving: nothing is left behind" "demo.gpg" \
    "$(ls -A "$tmp/config/ttp" | tr '\n' ' ' | sed 's/ $//')"
cp "$tmp/config/ttp/demo.gpg" "$tmp/demo.backup"
out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/killbin/gpg main -xr demo 2>&1)
check "-xr stopped by a signal while saving: killed by it" 143 "$?"
# shellcheck disable=SC2012
check "-xr stopped by a signal while saving: the key is as it was, and nothing is left behind" "same demo.gpg" \
    "$(cmp -s "$tmp/demo.backup" "$tmp/config/ttp/demo.gpg" && echo same || echo changed) $(ls -A "$tmp/config/ttp" | tr '\n' ' ' | sed 's/ $//')"

# Keys saved before ttp read the passphrase itself were saved through
# gpg's own prompt, which changed some of what was typed.  Typing the
# same keys still opens them, and -r then saves them as typed.
# gkey FILE PASSPHRASE: save $key in FILE, encrypted with PASSPHRASE.
gkey() {
    printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback -q \
        --passphrase-fd 4 -c -o "$1" 4< <(printf '%s\n' "$2")
}
# gopens FILE PASSPHRASE: print the key in FILE if PASSPHRASE opens it.
gopens() {
    printf '%s\n' "$2" | "$real_gpg" --batch --pinentry-mode loopback -q \
        --passphrase-fd 0 -d "$1" 2> /dev/null
}
gkey "$tmp/config/ttp/tabbed.gpg" "tab here"
gkey "$tmp/config/ttp/accent.gpg" $'Stra\303e'
before=$(echo "$key" | totp)
runt 'tab\there\n' -x tabbed
after=$(echo "$key" | totp)
check "passphrase typed with a tab, saved by gpg's prompt: exit status" 0 "$rc"
out=$(printf '%s\n' "$out" | quiet | tail -n 1)
check "passphrase typed with a tab, saved by gpg's prompt: the code" yes \
    "$(test "$out" = "$before" -o "$out" = "$after" && echo yes || echo "no ($out)")"
runt 'Stra\0303\0237e\n' -xv accent
check "passphrase with a byte old gpg dropped: opens" "otpauth://totp/accent?secret=$key&issuer=accent" \
    "$(printf '%s\n' "$out" | quiet)"
runt 'tab\there\n' -xr tabbed
check "-xr with such a passphrase: exit status" 0 "$rc"
check "-xr with such a passphrase: the key is saved with it as typed" "$key" \
    "$(gopens "$tmp/config/ttp/tabbed.gpg" $'tab\there')"
check "-xr with such a passphrase: and no longer as gpg read it" "" \
    "$(gopens "$tmp/config/ttp/tabbed.gpg" "tab here")"
runt 'tab here\n' -x tabbed
check "after that, what gpg read no longer opens it" 1 "$rc"
# What was typed still does: the form that opens a key is the one used.
runt 'tab\there\n' -x tabbed
check "after that, the passphrase as typed opens it" 0 "$rc"
rm -f "$tmp/config/ttp/tabbed.gpg" "$tmp/config/ttp/accent.gpg"
# The same for a key that ttp saved, under a passphrase with a byte that
# old gpg dropped.
mkdir -p "$tmp/forms"
printf 'Stra\303\237e\nStra\303\237e\n' > "$tmp/answers"
(keydir=$tmp/forms ttydev=$tmp/answers gpgcmd=$real_gpg main -xc sharp > /dev/null 2>&1 <<< "$key")
out=$(keydir=$tmp/forms ttydev=$tmp/answers gpgcmd=$real_gpg main -x sharp 2>&1)
check "a key saved under a passphrase with other forms opens with it" 0 "$?"
check "a key saved under a passphrase with other forms: saved as typed" "$key" \
    "$(gopens "$tmp/forms/sharp.gpg" $'Stra\303\237e')"
check "a key saved under a passphrase with a byte old gpg dropped: nothing is said of the passphrase" 0 \
    "$(printf '%s\n' "$out" | grep -c 'this passphrase')"

# A key that ttp saves under a passphrase with a tab or a control
# character in it, or one too long for gpg's own prompt, opens only
# where ttp reads the passphrase, which for a code and for -v is with
# -n.  ttp says so once it has saved a key under one, and only then.
mkdir -p "$tmp/noted" "$tmp/noencbin"
# A gpg that fails when it is asked to encrypt.
cat > "$tmp/noencbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -c "*) exit 2 ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/noencbin/gpg"
# noted ANSWERS ARGS...: run ttp on the keys in $tmp/noted, typing
# ANSWERS (with \n escapes) at its prompts, with the gpg in $notedgpg if
# that is set; sets $out and $rc.
noted() {
    printf '%b' "$1" > "$tmp/answers"
    shift
    out=$(keydir=$tmp/noted ttydev=$tmp/answers gpgcmd=${notedgpg:-$real_gpg} main "$@" 2>&1)
    rc=$?
}
# said_after WORDS NAME: whether $out has WORDS and then, on the next
# line, the note about a passphrase with a tab, for the key NAME.
said_after() {
    local nl=$'\n'
    case "$out" in
        *"$1$nl$prog: this passphrase $tabbed_note: for a code, or for -v, put -n first ('$prog -n $2')") echo yes ;;
        *) echo "no: $out" ;;
    esac
}
noted 'a\tb\na\tb\n' -xc first <<< "$key"
check "-xc, a first key under a passphrase with a tab: exit status" 0 "$rc"
check "-xc, a first key under a passphrase with a tab: says that the key needs -n" yes \
    "$(said_after "Repeat passphrase: " first)"
check "-xc, a first key under a passphrase with a tab: saved under it as typed" "$key" \
    "$(gopens "$tmp/noted/first.gpg" $'a\tb')"
noted 'a\tb\n' -xc second <<< "$key"
check "-xc, another key under that passphrase: says so of that key" "0 yes" \
    "$rc $(said_after "Passphrase: " second)"
# The note has the key's name as ttp shows names elsewhere.  -c takes a
# name with a character in it that doesn't show at all (here a byte
# order mark), and -r one with a control character, for a key that has
# it already.
noted 'a\tb\n' -xc $'bo\357\273\277m' <<< "$key"
check "-xc under that passphrase, a name that isn't shown as it is: the note has it as it is shown" "0 yes" \
    "$rc $(said_after "Passphrase: " "bo?m")"
mv "$tmp/noted/"$'bo\357\273\277m.gpg' "$tmp/noted/"$'odd\033[2Jname.gpg'
noted 'a\tb\n' -xr $'odd\033[2Jname'
check "-xr under that passphrase, a name with a control character: the note has it as it is shown" "0 yes" \
    "$rc $(said_after "Re-encrypted odd?[2Jname's key." "odd?[2Jname")"
rm -f "$tmp/noted/"$'odd\033[2Jname.gpg'
notedgpg=$tmp/noencbin/gpg noted 'a\tb\n' -xc third <<< "$key"
check "-xc under that passphrase, the key not saved: nothing is said of the passphrase" "1 0" \
    "$rc $(printf '%s\n' "$out" | grep -c 'this passphrase')"
noted 'a\tb\n' -xr first
check "-xr under that passphrase: says so once the key is saved" "0 yes" \
    "$rc $(said_after "Re-encrypted first's key." first)"
notedgpg=$tmp/noencbin/gpg noted 'a\tb\n' -xr first
check "-xr under that passphrase, the key not saved: nothing is said of the passphrase" "1 0" \
    "$rc $(printf '%s\n' "$out" | grep -c 'this passphrase')"
noted '\na\tb\n' -xC <<< "otpauth://totp/Two:me?secret=$key&issuer=Two"
check "-xC under that passphrase: says so once the keys are imported" "0 yes" \
    "$rc $(said_after "Imported two." service)"
notedgpg=$tmp/noencbin/gpg noted '\na\tb\n' -xC <<< "otpauth://totp/Three:me?secret=$key&issuer=Three"
check "-xC under that passphrase, nothing imported: nothing is said of the passphrase" "1 0" \
    "$rc $(printf '%s\n' "$out" | grep -c 'this passphrase')"
# -R says it of the new passphrase, not of the one the keys had.  (One
# key is enough to see that, and quicker.)
rm -f "$tmp/noted/first.gpg" "$tmp/noted/two.gpg"
noted 'a\tb\nplain words\nplain words\n' -xR
check "-xR from that passphrase to a plain one: nothing is said of either" "0 0" \
    "$rc $(printf '%s\n' "$out" | grep -c 'this passphrase')"
noted 'plain words\nc\0001d\nc\0001d\n' -xR
check "-xR to a passphrase with a control character: says so once the keys are saved" "0 yes" \
    "$rc $(said_after "Re-encrypted 1 of 1 keys." service)"
check "-xR to a passphrase with a control character: the keys are saved under it as typed" "$key" \
    "$(gopens "$tmp/noted/second.gpg" $'c\001d')"
notedgpg=$tmp/noencbin/gpg noted 'c\0001d\ne\tf\ne\tf\n' -xR
check "-xR to such a passphrase, no key saved: nothing is said of the passphrase" "1 0" \
    "$rc $(printf '%s\n' "$out" | grep -c 'this passphrase')"
# The length is counted in bytes, and 255 of them are not too many.
noted 'c\0001d\n'"0$long"'\n'"0$long"'\n' -xR
check_contains "-xR to a passphrase of 256 bytes: says that gpg's own prompt takes fewer" \
    "$prog: this passphrase $long_note: for a code, or for -v, put -n first ('$prog -n service')" "$out"
noted "0$long"'\n'"$long"'\n'"$long"'\n' -xR
check "-xR to a passphrase of 255 bytes: nothing is said of it" "0 0" \
    "$rc $(printf '%s\n' "$out" | grep -c 'this passphrase')"
# It is said where only some of the keys were saved, too.  Here one key
# of two is under a passphrase that is never typed, so -R leaves it.
cp "$tmp/whole.gpg" "$tmp/noted/other.gpg"
touch -t 200001010000 "$tmp/noted/other.gpg"
noted "$long"'\ng\th\ng\th\n' -xR
check "-xR to a passphrase with a tab, one key of two saved: says so, and then which key was left" \
    "1 Re-encrypted 1 of 2 keys."$'\n'"$prog: this passphrase $tabbed_note: for a code, or for -v, put -n first ('$prog -n service')"$'\n'"$prog: these keys were left as they were: other" \
    "$rc $(printf '%s\n' "$out" | tail -n 3)"
# And here one of two is imported: this gpg fails to save the key that
# is to be called bad.
mkdir -p "$tmp/halfencbin"
cat > "$tmp/halfencbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -c "*"/.bad.gpg.new "*) exit 2 ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/halfencbin/gpg"
notedgpg=$tmp/halfencbin/gpg noted '\n\ng\th\n' -xC \
    <<< "otpauth://totp/Good:me?secret=$key&issuer=Good"$'\n'"otpauth://totp/Bad:me?secret=$key&issuer=Bad"
check "-xC under that passphrase, one key of two imported: says so, and then which key wasn't" \
    "1 Imported good."$'\n'"$prog: this passphrase $tabbed_note: for a code, or for -v, put -n first ('$prog -n service')"$'\n'"$prog: couldn't import: bad" \
    "$rc $(printf '%s\n' "$out" | tail -n 3)"

# A mistake with the passphrase gets two more tries.
mkdir -p "$tmp/retry"
printf '%s\n' one two three three > "$tmp/answers"
out=$(keydir=$tmp/retry ttydev=$tmp/answers gpgcmd=$real_gpg main -xc first 2>&1 <<< "$key")
check "-xc, a first key, passphrases differ once: exit status" 0 "$?"
check_contains "-xc, a first key, passphrases differ once: says so" "the passphrases don't match" "$out"
check "-xc, a first key, passphrases differ once: the pair that matched is used" "$key" \
    "$(gopens "$tmp/retry/first.gpg" three)"
mkdir -p "$tmp/retry2"
printf '%s\n' "" four four > "$tmp/answers"
out=$(keydir=$tmp/retry2 ttydev=$tmp/answers gpgcmd=$real_gpg main -xc first 2>&1 <<< "$key")
check "-xc, a first key, an empty passphrase once: exit status" 0 "$?"
check_contains "-xc, a first key, an empty passphrase once: says so" "the passphrase can't be empty" "$out"
check "-xc, a first key, an empty passphrase once: the next pair is used" "$key" \
    "$(gopens "$tmp/retry2/first.gpg" four)"
printf '%s\n' wrong1 wrong2 three > "$tmp/answers"
out=$(keydir=$tmp/retry ttydev=$tmp/answers gpgcmd=$real_gpg main -xc second 2>&1 <<< "$key")
check "-xc, wrong passphrase twice: exit status" 0 "$?"
check "-xc, wrong passphrase twice: says so each time" 2 \
    "$(printf '%s\n' "$out" | grep -c "that isn't your keys' passphrase")"
printf '%s\n' wrong1 wrong2 wrong3 three > "$tmp/answers"
out=$(keydir=$tmp/retry ttydev=$tmp/answers gpgcmd=$real_gpg main -xc third 2>&1 <<< "$key")
check "-xc, wrong passphrase three times: exit status" 1 "$?"
check "-xc, wrong passphrase three times: no file" no "$(test -e "$tmp/retry/third.gpg" && echo yes || echo no)"

# -R, with the passphrases typed at its prompts.  ttp's functions were
# sourced above; main runs in a subshell, as it exits.  This gpg logs its
# arguments, and while $tmp/noenc exists, it fails after encrypting.
mkdir -p "$tmp/rkeys" "$tmp/countbin"
cat > "$tmp/countbin/gpg" <<EOF
#!/bin/sh
echo "\$*" >> "$tmp/gpg-args"
case " \$* " in
    *" -c "*) test -e "$tmp/noenc" && { "$real_gpg" "\$@"; exit 2; } ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/countbin/gpg"

# rekey ANSWERS...: run ttp -xR on the keys in $tmp/rkeys, typing
# ANSWERS at its prompts; sets $out, $rc and $decrypts, the number of
# times it ran gpg to decrypt.
rekey() {
    printf '%s\n' "$@" > "$tmp/answers"
    : > "$tmp/gpg-args"
    out=$(keydir=$tmp/rkeys ttydev=$tmp/answers gpgcmd=$tmp/countbin/gpg main -xR 2>&1)
    rc=$?
    decrypts=$(grep -c ' -d ' "$tmp/gpg-args")
}

# rkey NAME PASSPHRASE [KEY]: save KEY (by default $key) as NAME,
# encrypted with PASSPHRASE and the weak test defaults.
rkey() {
    printf '%s\n' "${3-$key}" | "$real_gpg" --batch --pinentry-mode loopback -q \
        --passphrase-fd 4 -c -o "$tmp/rkeys/$1.gpg" 4< <(printf '%s\n' "$2")
}

# opens NAME PASSPHRASE: print NAME's key if PASSPHRASE opens it.
opens() {
    printf '%s\n' "$2" | "$real_gpg" --batch --pinentry-mode loopback -q \
        --passphrase-fd 0 -d "$tmp/rkeys/$1.gpg" 2> /dev/null
}

# unchanged NAMES...: say whether each key matches its backup.
unchanged() {
    local name result=
    for name in "$@"; do
        if cmp -s "$tmp/rbackup/$name.gpg" "$tmp/rkeys/$name.gpg"; then
            result+=" same"
        else
            result+=" changed"
        fi
    done
    echo "${result# }"
}

# temp_files: list -R's temporary files left in $tmp/rkeys.
temp_files() {
    local f
    for f in "$tmp/rkeys"/.*.new; do
        test -e "$f" && echo "${f##*/}"
    done
}

rekey pass-a pass-new pass-new
check "-xR with no keys: exit status" 1 "$rc"
check_contains "-xR with no keys: message" "there are no keys to re-encrypt" "$out"

# k1 uses one passphrase, k2-k4 another, and k5 a third, which the tests
# don't type.  k6 opens with the first, but isn't a valid key.
rkey k1 pass-a
rkey k2 pass-b
rkey k3 pass-b
rkey k4 pass-b
rkey k5 pass-c
rkey k6 pass-a 'NOT!VALID'
cp -R "$tmp/rkeys" "$tmp/rbackup"
same6="same same same same same same"

rekey pass-a pass-new1 pass-new2
check "-xR, new passphrases differ: exit status" 1 "$rc"
check_contains "-xR, new passphrases differ: message" "the new passphrases don't match" "$out"
check "-xR, new passphrases differ: keys unchanged" "$same6" "$(unchanged k1 k2 k3 k4 k5 k6)"
check "-xR, new passphrases differ: nothing decrypted" 0 "$decrypts"

rekey pass-a "" ""
check "-xR, empty new passphrase: exit status" 1 "$rc"
check_contains "-xR, empty new passphrase: message" "the new passphrase can't be empty" "$out"
check "-xR, empty new passphrase: keys unchanged" "$same6" "$(unchanged k1 k2 k3 k4 k5 k6)"

touch "$tmp/noenc"
rekey pass-a pass-new pass-new pass-b ""
rm -f "$tmp/noenc"
check "-xR, gpg fails to encrypt: exit status" 1 "$rc"
check_contains "-xR, gpg fails to encrypt: message" "couldn't re-encrypt k1's key" "$out"
check "-xR, gpg fails to encrypt: keys unchanged" "$same6" "$(unchanged k1 k2 k3 k4 k5 k6)"
check "-xR, gpg fails to encrypt: no temporary files" "" "$(temp_files)"

rekey pass-a pass-new pass-new pass-wrong pass-b ""
check "-xR: exit status, as some keys were skipped" 1 "$rc"
check_contains "-xR: summary" "Re-encrypted 4 of 6 keys." "$out"
check_contains "-xR: a wrong passphrase is reported" "that passphrase doesn't open k2's key either" "$out"
check_contains "-xR: an invalid key is reported" "k6's key isn't a valid key" "$out"
check_contains "-xR: skipped keys are named" "these keys were left as they were: k5, k6" "$out"
# Asked about k2 twice (once wrongly) and k5 once; k3 and k4 open with
# the passphrase k2 needed.
check "-xR: asks only about keys no passphrase so far opens" 3 \
    "$(printf '%s\n' "$out" | grep -c 'Passphrase for k[25] ')"
# k1 1, k2 4 (pass-a, pass-new, pass-wrong, pass-b), k3 1 and k4 1 (pass-b first),
# k5 3, k6 2.
check "-xR: tries the passphrase that last worked first" 12 "$decrypts"
for name in k1 k2 k3 k4; do
    check "-xR: the new passphrase opens $name" "$key" "$(opens $name pass-new)"
done
check "-xR: skipped keys unchanged" "same same" "$(unchanged k5 k6)"
packets=$("$real_gpg" --batch --list-only --list-packets "$tmp/rkeys/k2.gpg" 2>&1)
check_contains "-xR: now AES-256" "cipher 9," "$packets"
check_contains "-xR: now SHA-512" "hash 10" "$packets"
check_contains "-xR: now the most iterations" "count 65011712" "$packets"
# shellcheck disable=SC2012
check "-xR: key files are private" "-rw-------" "$(ls -l "$tmp/rkeys/k3.gpg" | cut -c1-10)"
check "-xR: no temporary files" "" "$(temp_files)"
check "-xR: passphrases never on gpg's command line" no \
    "$(grep -q 'pass-' "$tmp/gpg-args" && echo yes || echo no)"

# Running again, as after an interrupted run: keys already using the new
# passphrase open with it, without asking.
rekey pass-c pass-new pass-new ""
check "-xR again: summary" "Re-encrypted 5 of 6 keys." "$(printf '%s\n' "$out" | grep Re-encrypted)"
check "-xR again: asks only about k6" "k6" \
    "$(printf '%s\n' "$out" | sed -n 's/.*Passphrase for \([^ ]*\) .*/\1/p')"
check "-xR again: k5 now opens with the new passphrase" "$key" "$(opens k5 pass-new)"

# A file gpg can't read is left alone, without asking for a passphrase
# that couldn't open it.  The answers end at k6's question, which skips
# it, as an empty answer does.
echo "not a key" > "$tmp/rkeys/k7.gpg"
rekey pass-new pass-newer pass-newer
check "-xR, file that isn't a key: exit status" 1 "$rc"
check_contains "-xR, file that isn't a key: summary" "Re-encrypted 5 of 7 keys." "$out"
check_contains "-xR, file that isn't a key: message" "couldn't decrypt k7's key; leaving it as it is" "$out"
check "-xR, file that isn't a key: not asked about" no \
    "$(printf '%s\n' "$out" | grep -q 'Passphrase for k7' && echo yes || echo no)"
check_contains "-xR, the answers end: the key is skipped" "these keys were left as they were: k6, k7" "$out"
check "-xR, file that isn't a key: left alone" "not a key" "$(cat "$tmp/rkeys/k7.gpg")"
check "-xR, file that isn't a key: the others are done" "$key" "$(opens k5 pass-newer)"
# Nor is one asked about that fails its integrity check: no other
# passphrase would open it either.
mkdir -p "$tmp/rdmg"
cp "$tmp/whole.gpg" "$tmp/rdmg/good.gpg"
cp "$tmp/changed.backup" "$tmp/rdmg/bad.gpg"
printf '%s\n' test-passphrase pass-new pass-new > "$tmp/answers"
out=$(keydir=$tmp/rdmg ttydev=$tmp/answers main -xR 2>&1)
check "-xR, a key file that fails its integrity check: exit status, and the summary" "1 Re-encrypted 1 of 2 keys." \
    "$? $(printf '%s\n' "$out" | grep Re-encrypted)"
check_contains "-xR, a key file that fails its integrity check: message" \
    "couldn't decrypt bad's key; leaving it as it is" "$out"
check "-xR, a key file that fails its integrity check: not asked about" no \
    "$(printf '%s\n' "$out" | grep -q 'Passphrase for bad' && echo yes || echo no)"
check "-xR, a key file that fails its integrity check: left alone, and the other is done" "same $key" \
    "$(cmp -s "$tmp/changed.backup" "$tmp/rdmg/bad.gpg" && echo same || echo changed) $(gopens "$tmp/rdmg/good.gpg" pass-new)"
rm -f "$tmp/rkeys/k7.gpg"

# Names are shown without their control characters by -R and -c too.
# The key here is the legacy one, a file that is always the same, so the
# passphrases tried on it are always wrong for it.
mkdir -p "$tmp/rnames"
echo "not a key" > "$tmp/rnames/"$'evil\033[2J.gpg'
legacy_key "$tmp/rnames/"$'tab\tbed.gpg'
touch -t 200001010000 "$tmp/rnames/"$'tab\tbed.gpg'
printf '%s\n' pass-a pass-b pass-b pass-c > "$tmp/answers"
out=$(keydir=$tmp/rnames ttydev=$tmp/answers gpgcmd=$real_gpg main -xR 2>&1)
check_contains "-xR, names with control characters: a file that isn't a key" \
    "couldn't decrypt evil?[2J's key; leaving it as it is" "$out"
check_contains "-xR, names with control characters: asking for a passphrase" \
    "Passphrase for tab?bed (none so far open it; leave empty to skip it): " "$out"
check_contains "-xR, names with control characters: a wrong passphrase" \
    "that passphrase doesn't open tab?bed's key either" "$out"
check_contains "-xR, names with control characters: the summary" \
    "these keys were left as they were: evil?[2J, tab?bed" "$out"
shown=$out
# The file that isn't a key is the newest, so the one a new key's
# passphrase is checked against: that can't be done, which is said once,
# and is not a wrong passphrase to try again.
printf '%s\n' test-passphrase test-passphrase test-passphrase > "$tmp/answers"
out=$(keydir=$tmp/rnames ttydev=$tmp/answers gpgcmd=$real_gpg main -xc new 2>&1 <<< "$key")
check "-xc when the newest key can't be read: exit status" 1 "$?"
check_contains "-xc when the newest key can't be read: message" \
    "couldn't decrypt evil?[2J's key, your newest, to check the passphrase" "$out"
check "-xc when the newest key can't be read: asks once" 1 "$(printf '%s\n' "$out" | grep -c 'Passphrase: ')"
shown+=$out
rm -f "$tmp/rnames/"$'evil\033[2J.gpg'
printf '%s\n' pass-a pass-b pass-c > "$tmp/answers"
out=$(keydir=$tmp/rnames ttydev=$tmp/answers gpgcmd=$real_gpg main -xc new 2>&1 <<< "$key")
check_contains "-xc with the wrong passphrase: the newest key's name is shown without control characters" \
    "it doesn't open tab?bed's key" "$out"
shown+=$out
# The same for a newest file that opens, and holds no key.
echo "NOT!VALID" | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase-fd 4 -c \
    -o "$tmp/rnames/"$'note\033[2J.gpg' 4< <(printf 'test-passphrase\n')
printf 'test-passphrase\n' > "$tmp/answers"
out=$(keydir=$tmp/rnames ttydev=$tmp/answers gpgcmd=$real_gpg main -xc new 2>&1 <<< "$key")
check_contains "-xc when the newest key file holds no key: message, with the file to move away" \
    "note?[2J's key, your newest, isn't a valid key, so the passphrase can't be checked with it; to add keys, move $tmp/rnames/note?[2J.gpg away" "$out"
shown+=$out
rm -f "$tmp/rnames/"$'note\033[2J.gpg'
case "$shown" in
    *$'\033'*|*$'\t'*) fail "-xR and -xc, names with control characters: one reached the terminal" "$shown" ;;
esac

# With no terminal to ask on, ttp says so, and does nothing: wherever it
# is ttp that asks, which for a code and for -v is with -n.  (Without
# -n it is gpg that wants the terminal there, and says so: see the
# tests of ttp on a terminal.)  These runs don't have the tests' own
# setting.
for mode in "-n -x" "-n -xv" -xr -xR -xC -xc; do
    # shellcheck disable=SC2086
    case $mode in
        -xR|-xC) set -- $mode ;;
        -xc) set -- $mode k9 ;;
        *) set -- $mode k1 ;;
    esac
    out=$(noagent='' keydir=$tmp/rkeys ttydev=$tmp/no-such-terminal gpgcmd=$real_gpg main "$@" 2>&1 <<< "$key")
    check "$mode without a terminal: exit status" 1 "$?"
    check "$mode without a terminal: message" "$prog: there is no terminal to ask for the passphrase on" "$out"
done
check "-xc without a terminal: no file" no "$(test -e "$tmp/rkeys/k9.gpg" && echo yes || echo no)"
# need_tty looks for the terminal first, so as to say plainly when there
# is none.  Should the terminal go away after that, each mode still
# stops when it comes to ask: it doesn't go on with an empty passphrase,
# or report work it didn't do.
for mode in "-n -x" -xr -xR -xC -xc; do
    # shellcheck disable=SC2086
    case $mode in
        -xR|-xC) set -- $mode ;;
        -xc) set -- $mode k9 ;;
        *) set -- $mode k1 ;;
    esac
    : > "$tmp/gpg-args"
    # shellcheck disable=SC2317,SC2329
    out=$(need_tty() { :; }
          noagent='' keydir=$tmp/rkeys ttydev=$tmp/no-such-terminal gpgcmd=$tmp/countbin/gpg main "$@" 2>&1 \
              <<< "otpauth://totp/Gone:me?secret=$key")
    check "$mode, the terminal gone after it was looked for: exit status" 1 "$?"
    check "$mode, the terminal gone after it was looked for: no passphrase is tried, nothing is saved" no \
        "$(grep -q -e ' -d ' -e ' -c ' "$tmp/gpg-args" && echo yes || echo no)"
    check "$mode, the terminal gone after it was looked for: says no more than that" no \
        "$(printf '%s\n' "$out" | grep -q -e 'that passphrase' -e Re-encrypted -e Imported && echo yes || echo no)"
done
check "-xC and -xc, the terminal gone after it was looked for: no files" "no no" \
    "$(test -e "$tmp/rkeys/gone.gpg" && echo yes || echo no) $(test -e "$tmp/rkeys/k9.gpg" && echo yes || echo no)"

# In POSIX mode, which POSIXLY_CORRECT in the environment turns on, a
# redirection that fails can end the shell before it says anything,
# and a bash before 5.1 can't read ttp at all.  ttp turns the mode off
# as it starts.
out=$(POSIXLY_CORRECT=1 "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/no-such-terminal" -n -x demo 2>&1)
check "with POSIXLY_CORRECT in the environment, -n -x without a terminal: exit status" 1 "$?"
check "with POSIXLY_CORRECT in the environment, -n -x without a terminal: message" \
    "ttp: there is no terminal to ask for the passphrase on" "$out"
out=$(keydir=$tmp/no-such-dir/ttp ttydev=$tmp/no-such-terminal gpgcmd=$real_gpg main -xc k9 2>&1 <<< "$key")
check "-xc without a terminal: no key directory is made" no "$(test -e "$tmp/no-such-dir" && echo yes || echo no)"

# -R upgrades a legacy key too.
mkdir -p "$tmp/lkeys"
legacy_key "$tmp/lkeys/old.gpg"
printf '%s\n' test-passphrase pass-new pass-new > "$tmp/answers"
out=$(keydir=$tmp/lkeys ttydev=$tmp/answers gpgcmd=$real_gpg main -xR 2>&1)
check "-xR with a legacy key: exit status" 0 "$?"
check_contains "-xR with a legacy key: summary" "Re-encrypted 1 of 1 keys." "$out"
check_kind "-xR with a legacy key: now current" current "$tmp/lkeys/old.gpg"
check "-xR with a legacy key: the new passphrase opens it" "$key" \
    "$(printf 'pass-new\n' | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase-fd 0 \
        -d "$tmp/lkeys/old.gpg" 2> /dev/null)"

run -l
check "-l: lists keys" demo "$out"

out=$(keydir=$tmp/config/ttp ttydev=$tmp/tty gpgcmd=$tmp/no-such-gpg main -x demo 2>&1)
check "without gpg: exit status" 1 "$?"
check_contains "without gpg: message" "gpg (GnuPG 2.1 or later) is needed" "$out"
check "without gpg: the passphrase isn't asked for" no \
    "$(printf '%s\n' "$out" | grep -qi 'passphrase' && echo yes || echo no)"
check "without gpg: -l still lists keys" demo "$(keydir=$tmp/config/ttp gpgcmd=$tmp/no-such-gpg main -l 2>&1)"

run --version
check "--version: exit status" 0 "$rc"
check "--version: prints dev outside a release" "ttp dev" "$out"
# The release workflow replaces this line with the release's version.
check "--version: one line for the release workflow to set" 1 "$(grep -cx 'version=dev' "$ttp")"

# The code depends on the current time, so accept the code from just
# before or just after running ttp.
before=$(echo "$key" | totp)
run -x demo
after=$(echo "$key" | totp)
check "-x: exit status" 0 "$rc"
check "-x: prints current code" yes \
    "$(test "$out" = "$before" -o "$out" = "$after" && echo yes || echo "no ($out)")"

# Getting a code turns the expiry warning on.  Pin totp to a second
# before the end of a period, by wrapping it, in a subshell.
out=$(eval "orig_$(declare -f totp)"
      # shellcheck disable=SC2317,SC2329
      totp() { orig_totp 59; }
      keydir=$tmp/config/ttp ttydev=$tmp/tty main -x demo 2>&1)
check "-x near the end of a period: the code" 287082 "$(printf '%s\n' "$out" | quiet)"
check_contains "-x near the end of a period: the warning" "this code expires in 1s" "$out"

run -xc demo <<< "$key"
check "-xc existing key: exit status" 1 "$rc"
check_contains "-xc existing key: message" "exists already" "$out"

run -x nosuch
check "-x unknown service: exit status" 1 "$rc"
check_contains "-x unknown service: message" "no key for nosuch" "$out"

run -xv nosuch
check "-xv unknown service: exit status" 1 "$rc"

for args in "" "-c" "-x" "a b c" "-l x" "-R x" "-xR x" "-C x" "-xC x" "--version x" "--completion"; do
    run $args
    check "usage for '$args': exit status" 1 "$rc"
    check_contains "usage for '$args': message" "usage:" "$out"
done

runt '' -xc empty <<< ""
check "-xc with no key: exit status" 0 "$rc"
check_contains "-xc with no key: message" "Aborted." "$out"
check "-xc with no key: no file" no "$(test -e "$tmp/config/ttp/empty.gpg" && echo yes || echo no)"

runt '' -xc bad <<< "NOT!VALID"
check "-xc with bad key: exit status" 1 "$rc"
check "-xc with bad key: no file" no "$(test -e "$tmp/config/ttp/bad.gpg" && echo yes || echo no)"

PATH="$tmp/failbin:$PATH" runt 'test-passphrase\n' -xc broken <<< "$key"
check "-xc when gpg fails: exit status" 1 "$rc"
check "-xc when gpg fails: no file" no "$(test -e "$tmp/config/ttp/broken.gpg" && echo yes || echo no)"

# Once there are keys, new ones must use their passphrase, asked for once.
runt 'not-the-passphrase\n' -xc other <<< "$key"
check "-xc with the wrong passphrase: exit status" 1 "$rc"
check_contains "-xc with the wrong passphrase: message" \
    "that isn't your keys' passphrase: it doesn't open demo's key" "$out"
check "-xc with the wrong passphrase: no file" no \
    "$(test -e "$tmp/config/ttp/other.gpg" && echo yes || echo no)"

for name in ../escape a/b .hidden -dash; do
    for mode in -xc -x -xv -xr; do
        run $mode "$name" <<< "$key"
        check "$mode '$name': exit status" 1 "$rc"
        # With -x, a lone "-dash" argument is rejected as an unknown option.
        case "$mode $name" in
            "-x -dash") want="usage:" ;;
            *) want="invalid service name" ;;
        esac
        check_contains "$mode '$name': message" "$want" "$out"
    done
done
check "invalid names: no files written" "demo.gpg" "$(cd "$tmp/config/ttp" && echo *)"
check "invalid names: nothing outside the key directory" no \
    "$(test -e "$tmp/config/escape.gpg" && echo yes || echo no)"

# A new name can't have a control character in it, but ttp 1.2 let them
# in: from a file with Windows line endings it saved "github" with a
# carriage return after it, and a QR code's label could put an escape
# sequence in a name.  Keys with such names still work, and the names
# are shown with "?" for what would act on the terminal.
cr_name=$'git\rhub'
esc_name=$'evil\033[2J'
cp "$tmp/config/ttp/demo.gpg" "$tmp/config/ttp/$cr_name.gpg"
echo "not a key" > "$tmp/config/ttp/$esc_name.gpg"
run -x "$cr_name"
check "key named with a control character: gives a code" "0 6" "$rc ${#out}"
run -xv "$cr_name"
check "key named with a control character: -xv" "otpauth://totp/git%0Dhub?secret=$key&issuer=git%0Dhub" "$out"
runt 'test-passphrase\n' -xr "$cr_name"
check "key named with a control character: -xr" "0 Re-encrypted git?hub's key." \
    "$rc $(printf '%s\n' "$out" | tail -n 1)"
shown=$out
run -x "$esc_name"
check_contains "key named with a control character: shown without it" "ttp: couldn't decrypt evil?[2J's key" "$out"
shown+=$out
run -xc "$cr_name" <<< "$key"
check "key named with a control character: -xc: exit status" 1 "$rc"
check_contains "key named with a control character: -xc says it is there" "git?hub.gpg exists already" "$out"
shown+=$out
run -xc $'new\rname' <<< "$key"
check "new name with a control character: exit status" 1 "$rc"
check_contains "new name with a control character: message" "invalid service name: 'new?name'" "$out"
shown+=$out
run -x $'no\033key'
check "name with a control character and no key: exit status" 1 "$rc"
check_contains "name with a control character and no key: message" "invalid service name: 'no?key'" "$out"
shown+=$out
run -x 'no such key'
check_contains "name with no key: message" "ttp: no key for no such key (run 'ttp -l' to list them)" "$out"
# -l gives a program the names as they are, as ls does; what it says
# about them on stderr is for a person to read.
check "-l, not to a terminal: the names as they are" "demo"$'\n'"$esc_name"$'\n'"$cr_name" \
    "$("$BASH" "$ttp" -l 2> /dev/null)"
mv "$tmp/config/ttp/$cr_name.gpg" "$tmp/cr.gpg"
legacy_key "$tmp/config/ttp/$cr_name.gpg"
out=$("$BASH" "$ttp" -l 2>&1 > /dev/null)
check_contains "-l: an old key's name is shown without its control characters" ": git?hub" "$out"
shown+=$out
run -x "$cr_name"
check_contains "old key named with a control character: the advice shows the name without it" \
    "git?hub's key uses older encryption; run 'ttp -r git?hub' to upgrade it" "$out"
shown+=$out
# (The legacy key is a file that is always the same, so this passphrase
# is always wrong for it.)
runt 'wrong-passphrase\n' -x "$cr_name"
check_contains "key named with a control character, wrong passphrase: shown without it" \
    "that passphrase doesn't open git?hub's key" "$out"
shown+=$out
run --completion $'fi\033sh'
check_contains "--completion with a control character: shown without it" "no completion for 'fi?sh'" "$out"
shown+=$out
case "$shown" in
    *$'\033'*|*$'\r'*) fail "key named with a control character: one reached the terminal" "$shown" ;;
esac
rm -f "$tmp/config/ttp/$cr_name.gpg" "$tmp/config/ttp/$esc_name.gpg"
# Only the rule about control characters gives way to a key that is
# there: these names are refused though files answer to them.
cp "$tmp/config/ttp/demo.gpg" "$tmp/config/ttp/.hidden.gpg"
cp "$tmp/config/ttp/demo.gpg" "$tmp/config/outside.gpg"
for name in .hidden ../outside; do
    run -x "$name"
    check_contains "a key file under a name that isn't allowed ($name): refused" "invalid service name" "$out"
done
rm -f "$tmp/config/ttp/.hidden.gpg" "$tmp/config/outside.gpg"
# On a terminal that doesn't take UTF-8, a name is shown without the
# bytes that are control characters there.
out=$(utf8_terminal='' keydir=$tmp/config/ttp ttydev=$tmp/tty main -x $'caf\303\251\2332J' 2>&1)
check_contains "a name on a terminal that doesn't take UTF-8: shown without its control bytes" \
    $'no key for caf\303\251?2J' "$out"

runt 'test-passphrase\n' -xc "my bank" <<< "$key"
check "-xc name with a space: exit status" 0 "$rc"
check "-xc with keys: asks for the passphrase once" "1 0" \
    "$(printf '%s\n' "$out" | grep -c 'Passphrase: ') $(printf '%s\n' "$out" | grep -c 'Repeat')"
run -x "my bank"
check "-x name with a space: exit status" 0 "$rc"
rm -f "$tmp/config/ttp/my bank.gpg"

# -c reading a QR code from the screen.  ttp's functions were sourced
# above, so call main directly, in a subshell, with a stand-in zbarimg
# that "sees" $tmp/screen, and with keydir pointed at the test's key
# directory.
cat > "$tmp/bin/zbarimg" <<EOF
#!/bin/sh
cat "$tmp/screen"
EOF
chmod +x "$tmp/bin/zbarimg"

# scan NAME ANSWERS: run "ttp -c NAME" with ANSWERS (with \n escapes)
# as the terminal input, setting $out and $rc.
scan() {
    printf '%b' "$2" > "$tmp/answers"
    out=$(keydir=$tmp/config/ttp ttydev=$tmp/answers DISPLAY=:0 main -c "$1" 2>&1)
    rc=$?
}

printf '%s\n' "$qr_lines" > "$tmp/screen"
scan scanned 'n\ny\ntest-passphrase\n' < /dev/null
check "-c from screen: exit status" 0 "$rc"
check_contains "-c from screen: asks which code" "Use B:bob? (y)" "$out"
run -xv scanned
check "-c from screen: stores the chosen URI" "$qr_b" "$out"

scan declined 'n\nn\n' < /dev/null
check "-c declining every code: exit status" 0 "$rc"
check_contains "-c declining every code: asks for a key" "Enter Base32-encoded authenticator key" "$out"
check "-c declining every code: no file" no "$(test -e "$tmp/config/ttp/declined.gpg" && echo yes || echo no)"

: > "$tmp/screen"
scan typed 'test-passphrase\n' <<< "$key"
check "-c with no QR code: exit status" 0 "$rc"
run -xv typed
check "-c with no QR code: stores the typed key" "otpauth://totp/typed?secret=$key&issuer=typed" "$out"
# A Google Authenticator export on screen: pick bob, the second key.
printf 'QR-Code:%s\n' "$export_two" > "$tmp/screen"
scan exported 'n\ny\ntest-passphrase\n' < /dev/null
check "-c from an export on screen: exit status" 0 "$rc"
check_contains "-c from an export on screen: asks about alice" "Use Example:alice@example.com? (y)" "$out"
run -xv exported
check "-c from an export on screen: stores the chosen key" "$uri_bob" "$out"
run -x exported
check "-x with a key from an export: 8 digits" 8 "${#out}"

# A pasted export URI: pick alice, the first key.
: > "$tmp/screen"
scan pasted 'y\ntest-passphrase\n' <<< "$export_two"
check "-c with a pasted export: exit status" 0 "$rc"
run -xv pasted
check "-c with a pasted export: stores the chosen key" "$uri_alice" "$out"

scan none 'n\nn\n' <<< "$export_two"
check "-c declining every key in a pasted export: exit status" 0 "$rc"
check_contains "-c declining every key in a pasted export: message" "Aborted." "$out"
check "-c declining every key in a pasted export: no file" no \
    "$(test -e "$tmp/config/ttp/none.gpg" && echo yes || echo no)"

# An export with no end, from a pipe: all that is there is offered.
scan nopart 'y\ntest-passphrase\n' <<< "${export_two_raw:0:111}"
check "-c with an export that has no part count, piped in: exit status" 0 "$rc"
run -xv nopart
check "-c with an export that has no part count, piped in: stores the key" "$uri_alice" "$out"
rm -f "$tmp/config/ttp/nopart.gpg"

scan cut '' <<< "${export_two_raw:0:120}"
check "-c with a pasted export that was cut short: exit status" 1 "$rc"
check_contains "-c with a pasted export that was cut short: message" "bad Google Authenticator export" "$out"
# It was piped in, so there is no advice to pipe it in.
check "-c with a pasted export that was cut short: doesn't say to pipe it in" no \
    "$(printf '%s\n' "$out" | grep -q 'pipe it in' && echo yes || echo no)"
check "-c with a pasted export that was cut short: no file" no \
    "$(test -e "$tmp/config/ttp/cut.gpg" && echo yes || echo no)"

scan windows 'test-passphrase\n' <<< "$key"$'\r'
check "-c with a key from a Windows file: exit status" 0 "$rc"
run -xv windows
check "-c with a key from a Windows file: no carriage return is stored" \
    "otpauth://totp/windows?secret=$key&issuer=windows" "$out"
rm -f "$tmp/config/ttp/windows.gpg"

# -C, with the zbarimg stand-in above and the logging gpg from the -R
# tests.
mkdir -p "$tmp/ckeys"
# cimport MODE ANSWERS...: run "ttp MODE" (-C or -xC) with $tmp/ckeys
# as the key directory, typing ANSWERS at its prompts.
cimport() {
    local mode=$1
    shift
    printf '%s\n' "$@" > "$tmp/answers"
    : > "$tmp/gpg-args"
    out=$(keydir=$tmp/ckeys ttydev=$tmp/answers gpgcmd=$tmp/countbin/gpg DISPLAY=:0 main "$mode" 2>&1)
    rc=$?
}
# ckey NAME: print the key imported as NAME.
ckey() {
    printf 'pass-imp\n' | "$real_gpg" --batch --pinentry-mode loopback -q \
        --passphrase-fd 0 -d "$tmp/ckeys/$1.gpg" 2> /dev/null
}
# ckeys: list the files in $tmp/ckeys, including hidden ones.
ckeys() {
    local f list=''
    for f in "$tmp/ckeys"/* "$tmp/ckeys"/.*; do
        case "${f##*/}" in
            .|..|'*'|'.*') ;;
            *) list+="${list:+ }${f##*/}" ;;
        esac
    done
    echo "$list"
}

: > "$tmp/screen"
cimport -xC < /dev/null
check "-xC with nothing pasted: exit status" 1 "$rc"
check_contains "-xC with nothing pasted: asks for URIs" "Paste otpauth-migration:// or otpauth:// URIs" "$out"
check_contains "-xC with nothing pasted: message" "no keys found" "$out"
check "-xC with nothing pasted: doesn't say that anything was piped in" no \
    "$(printf '%s\n' "$out" | grep -q 'piped in' && echo yes || echo no)"
cimport -xC <<< "not a URI"
check "-xC with no URIs pasted: exit status" 1 "$rc"
check_contains "-xC with no URIs pasted: message" "$prog: no keys found in what was piped in" "$out"
check "-xC with no URIs pasted: nothing about the screen, which -x leaves alone" no \
    "$(printf '%s\n' "$out" | grep -q 'on screen' && echo yes || echo no)"
# With a display, say that the screen wasn't looked at.
printf 'QR-Code:%s\n' "$qr_a" > "$tmp/screen"
cimport -C <<< "not a URI"
check_contains "-C with no URIs piped in and a code on screen: says the screen wasn't read" \
    "$prog: no keys found in what was piped in (QR codes on screen are only read when nothing is)" "$out"
: > "$tmp/screen"

printf 'QR-Code:%s\n' "$export_two" > "$tmp/screen"
cimport -C n n < /dev/null
check "-C declining every key: exit status" 0 "$rc"
check_contains "-C declining every key: message" "Nothing to import." "$out"
check "-C declining every key: no passphrase asked" no \
    "$(printf '%s\n' "$out" | grep -qi passphrase && echo yes || echo no)"
check "-C declining every key: no files" "" "$(ckeys)"

cimport -C "" "" pass-a pass-b < /dev/null
check "-C, passphrases differ: exit status" 1 "$rc"
check_contains "-C, passphrases differ: message" "the passphrases don't match" "$out"
check "-C, passphrases differ: no files" "" "$(ckeys)"

cimport -C "" "" "" < /dev/null
check "-C, empty passphrase: exit status" 1 "$rc"
check_contains "-C, empty passphrase: message" "the passphrase can't be empty" "$out"
check "-C, empty passphrase: no files" "" "$(ckeys)"

touch "$tmp/noenc"
cimport -C "" "" pass-imp pass-imp < /dev/null
rm -f "$tmp/noenc"
check "-C, gpg fails to encrypt: exit status" 1 "$rc"
check_contains "-C, gpg fails to encrypt: message" "couldn't import: example, bob" "$out"
check "-C, gpg fails to encrypt: no files" "" "$(ckeys)"

# Both exports on screen, with a key called big-co already stored.  Keep
# Big Co's key under the suggested name, carol's as example, skip Zoë's,
# try two names for alice before settling on alice, and keep bob's.
printf 'QR-Code:%s\nQR-Code:%s\n' "$export_mixed" "$export_two" > "$tmp/screen"
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase pass-imp \
    -c -o "$tmp/ckeys/big-co.gpg"
cp "$tmp/ckeys/big-co.gpg" "$tmp/big-co.backup"
cimport -C "" y n work/alice example alice "" pass-wrong < /dev/null
check "-C with the wrong passphrase: exit status" 1 "$rc"
check_contains "-C with the wrong passphrase: message" \
    "that isn't your keys' passphrase: it doesn't open big-co's key" "$out"
check "-C with the wrong passphrase: nothing imported" "big-co.gpg" "$(ckeys)"
cimport -C "" y n work/alice example alice "" pass-imp < /dev/null
check "-C: exit status" 0 "$rc"
check "-C with keys: asks for their passphrase once" "1 0" \
    "$(printf '%s\n' "$out" | grep -c 'Passphrase: ') $(printf '%s\n' "$out" | grep -c 'Repeat')"
check_contains "-C: skips the HOTP key" "skipping counter: counter-based (HOTP)" "$out"
check_contains "-C: suggests the issuer and account when the issuer is taken" \
    "Import Big Co:sha256 user as big-co-sha256-user? (Y/n/other name)" "$out"
check_contains "-C: suggests the issuer" "Import Example:carol as example?" "$out"
check_contains "-C: suggests a name for a label with no issuer" "Import Zoë & co as zoë-co?" "$out"
check_contains "-C: names taken in this import count" \
    "Import Example:alice@example.com as example-alice@example.com?" "$out"
check_contains "-C: rejects an invalid name" "invalid service name: 'work/alice'" "$out"
check_contains "-C: rejects a name in use" "there's already a key called example" "$out"
check_contains "-C: summary" "Imported big-co-sha256-user, example, alice, bob." "$out"
check "-C: files" "alice.gpg big-co-sha256-user.gpg big-co.gpg bob.gpg example.gpg" "$(ckeys)"
check "-C: Big Co's key" \
    "otpauth://totp/Big%20Co:sha256%20user?secret=ONUGC43FMNZGK5BB&issuer=Big%20Co&algorithm=SHA256" \
    "$(ckey big-co-sha256-user)"
check "-C: carol's key" "otpauth://totp/Example:carol?secret=IV4GC3LQNRSTU6A&issuer=Example" "$(ckey example)"
check "-C: alice's key" "$uri_alice" "$(ckey alice)"
check "-C: bob's key" "$uri_bob" "$(ckey bob)"
check "-C: existing key unchanged" same \
    "$(cmp -s "$tmp/big-co.backup" "$tmp/ckeys/big-co.gpg" && echo same || echo changed)"
packets=$("$real_gpg" --batch --list-only --list-packets "$tmp/ckeys/alice.gpg" 2>&1)
check_contains "-C: AES-256" "cipher 9," "$packets"
check_contains "-C: SHA-512" "hash 10" "$packets"
check_contains "-C: the most iterations" "count 65011712" "$packets"
# shellcheck disable=SC2012
check "-C: key files are private" "-rw-------" "$(ls -l "$tmp/ckeys/bob.gpg" | cut -c1-10)"
check "-C: passphrase never on gpg's command line" no \
    "$(grep -q 'pass-' "$tmp/gpg-args" && echo yes || echo no)"

# URIs piped in: an export, a plain otpauth:// URI and an invalid one,
# then, after an empty line, one more.  All of a pipe or a file is read:
# only for lines typed at a terminal is an empty one the end.
rm -f "$tmp/ckeys"/*.gpg
: > "$tmp/screen"
cimport -xC "" n "" "" pass-imp pass-imp \
    < <(printf '%s\n%s\n%s\n\n%s\n' "$export_two" "otpauth://totp/GitHub:me?secret=$key&issuer=GitHub" \
        "otpauth://totp/Bad:x?secret=NOT!VALID" "otpauth://totp/After:blank?secret=$key")
check "-xC piped: exit status" 0 "$rc"
check "-xC piped: doesn't ask for URIs to be pasted" no \
    "$(printf '%s\n' "$out" | grep -q 'Paste ' && echo yes || echo no)"
check_contains "-xC piped: summary" "Imported example, github, after." "$out"
check_contains "-xC piped: skips an invalid key" "skipping Bad:x" "$out"
check "-xC piped: reads past an empty line" "after.gpg example.gpg github.gpg" "$(ckeys)"
check "-xC piped: the plain URI's key" "otpauth://totp/GitHub:me?secret=$key&issuer=GitHub" "$(ckey github)"

github_me="otpauth://totp/GitHub:me?secret=$key&issuer=GitHub"
bank_me="otpauth://totp/Bank:me?secret=$key&issuer=Bank"

# A file from Windows: a byte-order mark at the start, blanks and
# carriage returns around the lines, an empty line among them, and no
# newline after the last.
rm -f "$tmp/ckeys"/*.gpg
printf '\357\273\277 %s\r\n\r\n%s\r\n\t%s ' "$github_me" "$key" "$bank_me" > "$tmp/windows.txt"
cimport -xC "" "" pass-imp pass-imp < "$tmp/windows.txt"
check "-xC from a Windows file with no last newline: exit status" 0 "$rc"
check_contains "-xC from a Windows file with no last newline: summary" "Imported github, bank." "$out"
check_contains "-xC: says when it ignores a line" \
    "ignoring a line that isn't an otpauth://totp/ or otpauth-migration:// URI" "$out"
check "-xC from a Windows file with no last newline: the key, with no carriage return" "$github_me" "$(ckey github)"

# Yes and no in capitals are answers, not names.
rm -f "$tmp/ckeys"/*.gpg
cimport -xC No YES pass-imp pass-imp < <(printf '%s\n' "$github_me" "$bank_me")
check_contains "-xC: No skips a key and YES keeps one" "Imported bank." "$out"
check "-xC: No and YES are not taken for names" "bank.gpg" "$(ckeys)"

# An export that can't be read stops the import: its keys would be
# missing from what was imported, with nothing to show for it.
rm -f "$tmp/ckeys"/*.gpg
cimport -xC "" "" pass-imp pass-imp < <(printf '%s\n' "$github_me" "${export_two_raw:0:120}")
check "-xC with an export that was cut short: exit status" 1 "$rc"
check_contains "-xC with an export that was cut short: message" "bad Google Authenticator export" "$out"
check_contains "-xC with an export that was cut short: says nothing was imported" "nothing was imported" "$out"
check "-xC with an export that was cut short, piped in: doesn't say to pipe it in" no \
    "$(printf '%s\n' "$out" | grep -q 'pipe it in' && echo yes || echo no)"
check "-xC with an export that was cut short: asks nothing" no \
    "$(printf '%s\n' "$out" | grep -q 'Import ' && echo yes || echo no)"
check "-xC with an export that was cut short: no files" "" "$(ckeys)"
printf 'QR-Code:%s\nQR-Code:%s\n' "$github_me" "${export_two_raw:0:120}" > "$tmp/screen"
cimport -C "" pass-imp pass-imp < /dev/null
check "-C with a damaged export on screen: exit status" 1 "$rc"
check_contains "-C with a damaged export on screen: says nothing was imported" "nothing was imported" "$out"
check "-C with a damaged export on screen: doesn't ask for it to be pasted" no \
    "$(printf '%s\n' "$out" | grep -q 'Paste ' && echo yes || echo no)"
check "-C with a damaged export on screen: no files" "" "$(ckeys)"
: > "$tmp/screen"

cimport -xC n <<< "$export_part1"
check_contains "-xC with one part of an export: says so" "this is part 1 of an export in 3 parts" "$out"
printf 'QR-Code:%s\n' "$export_part1" > "$tmp/screen"
cimport -C n < /dev/null
check_contains "-C with one part of an export on screen: says so" "this is part 1 of an export in 3 parts" "$out"
: > "$tmp/screen"

# With stderr closed, ttp runs as it does with what it says discarded:
# the part is imported, though ttp can't say that it is one.  With bash
# 3.2 on macOS nothing would be, did stderr stay closed as ttp runs:
# bash opens pipes under its number, and what ttp says is then written
# to one, which fails; there it is kept (see the note about -n), and
# written among the keys that ttp reads from itself.  Elsewhere the
# part is imported either way: it is the run on macOS that this check
# is for.
rm -f "$tmp/ckeys"/*.gpg
printf '%s\n' "" pass-imp pass-imp > "$tmp/answers"
out=$(keydir=$tmp/ckeys ttydev=$tmp/answers gpgcmd=$tmp/countbin/gpg main -xC 2>&- <<< "$export_part1")
check "-xC with stderr closed, and one part of an export: imported all the same" \
    "0 Imported example. example.gpg" "$? $out $(ckeys)"

# An export that doesn't say how many parts it has: Google
# Authenticator's always do, but another program's may not.  Piped in,
# or read from the screen, it is all there, and is imported with a
# word about it.  (Typed at the terminal it is refused, as cut short:
# the tests on a terminal try that.)
rm -f "$tmp/ckeys"/*.gpg
cimport -xC "" pass-imp pass-imp <<< "${export_two_raw:0:111}"
check "-xC with an export that has no part count, piped in: exit status" 0 "$rc"
check_contains "-xC with an export that has no part count, piped in: says so" \
    "an export doesn't say how many parts it has, as Google Authenticator's do: check that all its keys are here" "$out"
check "-xC with an export that has no part count, piped in: imports what is there" "example.gpg" "$(ckeys)"
rm -f "$tmp/ckeys"/*.gpg
printf 'QR-Code:%s\n' "${export_two_raw:0:111}" > "$tmp/screen"
cimport -C "" pass-imp pass-imp < /dev/null
check_contains "-C with an export that has no part count, on screen: says so" \
    "an export doesn't say how many parts it has" "$out"
check "-C with an export that has no part count, on screen: imports what is there" "example.gpg" "$(ckeys)"
: > "$tmp/screen"

# With nothing on screen and nothing piped in, -C asks for URIs.
cimport -C < /dev/null
check_contains "-C with nothing on screen: asks for URIs" "Paste otpauth-migration:// or otpauth:// URIs" "$out"

# What is piped in is what is imported, whatever is on the screen: here,
# another key with the same label.
rm -f "$tmp/ckeys"/*.gpg
printf 'QR-Code:%s\n' "otpauth://totp/GitHub:me?secret=MZXW6YTBOI&issuer=GitHub" > "$tmp/screen"
cimport -C "" pass-imp pass-imp < <(printf '%s\n' "$github_me")
check "-C with a key piped in and another on screen: exit status" 0 "$rc"
check "-C with a key piped in and another on screen: imports the one piped in" "$github_me" "$(ckey github)"
rm -f "$tmp/ckeys"/*.gpg
printf '%s\n' "$bank_me" > "$tmp/uris.txt"
cimport -C "" pass-imp pass-imp < "$tmp/uris.txt"
check "-C with a file for input and a key on screen: imports the file's" "bank.gpg" "$(ckeys)"
# An export on screen that can't be read doesn't stop it either.
rm -f "$tmp/ckeys"/*.gpg
printf 'QR-Code:%s\n' "${export_two_raw:0:120}" > "$tmp/screen"
cimport -C "" pass-imp pass-imp < "$tmp/uris.txt"
check "-C with a file for input and a damaged export on screen: exit status" 0 "$rc"
: > "$tmp/screen"

# Blanks around an answer are not part of it.
rm -f "$tmp/ckeys"/*.gpg
cimport -xC 'y ' ' n' $'\t work ' pass-imp pass-imp \
    < <(printf '%s\n' "$github_me" "$bank_me" "otpauth://totp/Job:me?secret=$key&issuer=Job")
check_contains "-xC: an answer with blanks around it: summary" "Imported github, work." "$out"
check "-xC: an answer with blanks around it: files" "github.gpg work.gpg" "$(ckeys)"

# A label can't act on the terminal, or put control characters in a
# name; nor can a name that is typed.
rm -f "$tmp/ckeys"/*.gpg
cimport -xC $'a\033b' "" pass-imp pass-imp \
    <<< "otpauth://totp/Evil%1B%5B2J%0D%0ACorp%C2%9B31m:bob?secret=$key"
check "-xC, label with control characters: exit status" 0 "$rc"
check_contains "-xC, label with control characters: shown without them" \
    "Import Evil?[2J??Corp?31m:bob as evil-2j-corp-31m? (Y/n/other name)" "$out"
check_contains "-xC, typed name with a control character: refused" "invalid service name: 'a?b'" "$out"
case "$out" in
    *$'\033'*|*$'\r'*|*$'\302\233'*) fail "-xC, label with control characters: some reached the terminal" ;;
esac
check "-xC, label with control characters: none in the name" "evil-2j-corp-31m.gpg" "$(ckeys)"
# The same for the label of a key that is skipped.
cimport -xC <<< "otpauth://totp/Evil%1B%5B2J:x?secret=NOT!VALID"
check_contains "-xC, skipped key's label: shown without control characters" "skipping Evil?[2J:x" "$out"
case "$out" in
    *$'\033'*) fail "-xC, skipped key's label: an escape reached the terminal" ;;
esac
# A label that is too long for a name gives a short one.
rm -f "$tmp/ckeys"/*.gpg
cimport -xC "" pass-imp pass-imp <<< "otpauth://totp/$long$long$long?secret=$key"
check "-xC, a label too long for a file's name: exit status" 0 "$rc"
check "-xC, a label too long for a file's name: a short name" "${long:0:64}.gpg" "$(ckeys)"
# On a terminal that doesn't take UTF-8, the bytes that are control
# characters there are not shown, in a label or in the name suggested.
# The name itself keeps its UTF-8, and has a dash for the byte in the
# label that was not part of any character.
rm -f "$tmp/ckeys"/*.gpg
latin_uri="otpauth://totp/Stra%C3%9Fe%9B2J:x?secret=$key"
# Two keys with that label: the first under the name suggested, which
# is then typed for the second, and refused.  gpg fails to encrypt.
printf '%s\n' "" $'stra\303\237e-2j' n pass-imp pass-imp > "$tmp/answers"
touch "$tmp/noenc"
out=$(utf8_terminal='' keydir=$tmp/ckeys ttydev=$tmp/answers gpgcmd=$tmp/countbin/gpg main -xC 2>&1 \
    < <(printf '%s\n' "$latin_uri" "$latin_uri"))
rm -f "$tmp/noenc"
check_contains "-xC on a terminal that doesn't take UTF-8: the label and the name as shown" \
    "Import Stra?e?2J:x as stra?e-2j? (Y/n/other name)" "$out"
check_contains "-xC on a terminal that doesn't take UTF-8: a name that is taken" \
    "there's already a key called stra?e-2j" "$out"
check_contains "-xC on a terminal that doesn't take UTF-8: a key that couldn't be saved" \
    "couldn't import: stra?e-2j" "$out"
printf '%s\n' "" pass-imp pass-imp > "$tmp/answers"
out=$(utf8_terminal='' keydir=$tmp/ckeys ttydev=$tmp/answers gpgcmd=$real_gpg main -xC 2>&1 <<< "$latin_uri")
check_contains "-xC on a terminal that doesn't take UTF-8: the summary" "Imported stra?e-2j." "$out"
check "-xC on a terminal that doesn't take UTF-8: the name itself" $'stra\303\237e-2j.gpg' "$(ckeys)"

# Two names in one import can't differ only in case: on a Mac they
# would, as a rule, be one file.
rm -f "$tmp/ckeys"/*.gpg
cimport -xC GitHub github "" pass-imp pass-imp \
    < <(printf '%s\n' "otpauth://totp/GitHub:alice?secret=$key&issuer=GitHub" \
        "otpauth://totp/GitHub:bob?secret=$key&issuer=GitHub")
check_contains "-xC: doesn't suggest a name that differs only in case from an earlier one" \
    "Import GitHub:bob as github-bob?" "$out"
check_contains "-xC: nor accept one" "there's already a key called github" "$out"
check_contains "-xC: names that differ by more are fine" "Imported GitHub, github-bob." "$out"

# An import never replaces a key, even one that appears after the names
# were chosen: here, while the passphrase is asked for.
rm -f "$tmp/ckeys"/*.gpg
printf '%s\n' "" pass-imp pass-imp > "$tmp/answers"
out=$(eval "orig_$(declare -f ask_new_pass)"
      # shellcheck disable=SC2317,SC2329
      ask_new_pass() {
          orig_ask_new_pass
          echo other > "$keydir/github.gpg"
      }
      keydir=$tmp/ckeys ttydev=$tmp/answers gpgcmd=$real_gpg main -xC 2>&1 <<< "$github_me")
check "-xC, a key appears under a chosen name: exit status" 1 "$?"
check_contains "-xC, a key appears under a chosen name: message" "couldn't import: github" "$out"
check "-xC, a key appears under a chosen name: it is left alone" other "$(cat "$tmp/ckeys/github.gpg")"

# The key directory is made private, also when an import makes it.
printf '%s\n' "" pass-imp pass-imp > "$tmp/answers"
out=$(umask 022; keydir=$tmp/newdir/ttp ttydev=$tmp/answers gpgcmd=$real_gpg main -xC 2>&1 <<< "$github_me")
check "-xC with no key directory: exit status" 0 "$?"
# shellcheck disable=SC2012
check "-xC with no key directory: makes it private" "drwx------" "$(ls -ld "$tmp/newdir/ttp" | cut -c1-10)"

# With keys using different passphrases, from before ttp used one, new
# keys must use the newest key's.  The older key sorts first, so a
# check of the first key would pick it.
mkdir -p "$tmp/mixed"
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase pass-older \
    -c -o "$tmp/mixed/early.gpg"
touch -t 200001010000 "$tmp/mixed/early.gpg"
printf '%s\n' "$key" | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase pass-newer \
    -c -o "$tmp/mixed/late.gpg"
# madd PASSPHRASE: add a key called added to $tmp/mixed, typing PASSPHRASE.
madd() {
    printf '%s\n' "$1" > "$tmp/answers"
    out=$(keydir=$tmp/mixed ttydev=$tmp/answers gpgcmd=$real_gpg main -xc added 2>&1 <<< "$key")
    rc=$?
}
madd pass-older
check "mixed passphrases: the older key's is refused" 1 "$rc"
check_contains "mixed passphrases: names the newest key" "it doesn't open late's key" "$out"
check_contains "mixed passphrases: suggests -R" "-R' can give all your keys one passphrase" "$out"
madd pass-newer
check "mixed passphrases: the newest key's is used" 0 "$rc"
check "mixed passphrases: the new key opens with it" "$key" \
    "$(printf 'pass-newer\n' | "$real_gpg" --batch --pinentry-mode loopback -q --passphrase-fd 0 \
        -d "$tmp/mixed/added.gpg" 2> /dev/null)"
rm -f "$tmp/bin/zbarimg" "$tmp/config/ttp/scanned.gpg" "$tmp/config/ttp/typed.gpg" \
    "$tmp/config/ttp/exported.gpg" "$tmp/config/ttp/pasted.gpg"

# Clipboard tools.  Each stand-in records its arguments and input.
mkdir -p "$tmp/clipbin"
for tool in wl-copy xclip xsel; do
    cat > "$tmp/clipbin/$tool" <<EOF
#!/bin/sh
echo "$tool \$*" > "$tmp/clip"
cat >> "$tmp/clip"
EOF
    chmod +x "$tmp/clipbin/$tool"
done

# clip ENV...: get a code without -x, with the given environment and the
# stand-in clipboard tools first on PATH, setting $out, $rc and $clip.
clip() {
    rm -f "$tmp/clip"
    out=$(env PATH="$tmp/clipbin:$PATH" "$@" "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" demo 2>&1)
    rc=$?
    out=$(printf '%s\n' "$out" | quiet)
    clip=$(cat "$tmp/clip" 2>/dev/null)
}
before=$(echo "$key" | totp)
clip WAYLAND_DISPLAY=wayland-0 DISPLAY=:0
after=$(echo "$key" | totp)
copied=${clip#*$'\n'}
check "Wayland: exit status" 0 "$rc"
check "Wayland: message" "Sending code to Wayland clipboard" "$out"
check "Wayland: uses wl-copy" "wl-copy " "${clip%%$'\n'*}"
check "Wayland: copies the code" yes \
    "$(test "$copied" = "$before" -o "$copied" = "$after" && echo yes || echo "no ($copied)")"

clip DISPLAY=:0
check "X11: message" "Sending code to X clipboard" "$out"
check "X11: xclip uses the Ctrl-V clipboard" "xclip -selection clipboard -i" "${clip%%$'\n'*}"

# A real xclip would take over once the stand-in is removed, and be run
# on whatever display there is, so only try xsel when none is installed.
rm "$tmp/clipbin/xclip"
if ! command -v xclip > /dev/null; then
    clip DISPLAY=:0
    check "X11 without xclip: xsel uses the Ctrl-V clipboard" "xsel --clipboard --input" "${clip%%$'\n'*}"
else
    echo "  (xclip is installed; skipping the xsel test)"
fi

# A clipboard tool that fails: ttp says so, as the code is then nowhere.
cat > "$tmp/clipbin/xclip" <<'EOF'
#!/bin/sh
echo "Error: Can't open display: :0" >&2
exit 1
EOF
chmod +x "$tmp/clipbin/xclip"
clip DISPLAY=:0
check "clipboard tool that fails: exit status" 1 "$rc"
check_contains "clipboard tool that fails: message" \
    "ttp: xclip couldn't copy the code; 'ttp -x demo' prints it instead" "$out"
cp "$tmp/config/ttp/demo.gpg" "$tmp/config/ttp/"$'git\rhub.gpg'
out=$(env PATH="$tmp/clipbin:$PATH" DISPLAY=:0 "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" $'git\rhub' 2>&1)
check_contains "clipboard tool that fails, key named with a control character: shown without it" \
    "'ttp -x git?hub' prints it instead" "$out"
rm -f "$tmp/config/ttp/"$'git\rhub.gpg'
# xclip and wl-copy leave a process running to hold the clipboard.  It
# must not keep ttp's output open, or whatever reads that would wait.
cat > "$tmp/clipbin/xclip" <<EOF
#!/bin/sh
cat > "$tmp/clip"
sleep 15 &
EOF
started=$SECONDS
clip DISPLAY=:0
check "clipboard tool that stays running: exit status" 0 "$rc"
check "clipboard tool that stays running: ttp's output still ends" yes \
    "$(test $((SECONDS - started)) -lt 10 && echo yes || echo "no, after $((SECONDS - started))s")"

rm -f "$tmp/clip"
out=$(env PATH="$tmp/clipbin:$PATH" WAYLAND_DISPLAY=wayland-0 DISPLAY=:0 \
    "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" -x demo 2>&1 | quiet)
check "-x with Wayland and X11: prints the code" 6 "${#out}"
check "-x with Wayland and X11: no clipboard" no "$(test -e "$tmp/clip" && echo yes || echo no)"

mkdir -p "$tmp/macbin"
cat > "$tmp/macbin/pbcopy" <<EOF
#!/bin/sh
echo "pbcopy \$*" > "$tmp/clip"
cat >> "$tmp/clip"
EOF
chmod +x "$tmp/macbin/pbcopy"
# On a Mac, pbcopy is used whatever X11 tools are installed, and whatever
# DISPLAY says: there is an xclip and an xsel on PATH here.
rm -f "$tmp/clip"
out=$(env PATH="$tmp/macbin:$tmp/clipbin:$PATH" OSTYPE=darwin23 DISPLAY=:0 \
    "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" demo 2>&1 | quiet)
check "macOS: message" "Sending code to OSX clipboard" "$out"
check "macOS: uses pbcopy, not an X11 tool" "pbcopy " "$(sed -n 1p "$tmp/clip")"
check "macOS: copies a code" 6 "$(sed -n 2p "$tmp/clip" | tr -d '\n' | wc -c | tr -d ' ')"
rm -f "$tmp/clip"
out=$(env PATH="$tmp/macbin:$tmp/clipbin:$PATH" OSTYPE=darwin23 \
    "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" -x demo 2>&1 | quiet)
check "macOS: -x prints the code" 6 "${#out}"
check "macOS: -x leaves the clipboard alone" no "$(test -e "$tmp/clip" && echo yes || echo no)"

# Elsewhere pbcopy is used last, so only test it when no real xclip or
# xsel is installed to take precedence.
if ! command -v xclip > /dev/null && ! command -v xsel > /dev/null; then
    rm -f "$tmp/clip"
    out=$(env PATH="$tmp/macbin:$PATH" DISPLAY=:0 "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" demo 2>&1 | quiet)
    check "pbcopy: message" "Sending code to OSX clipboard" "$out"
    check "pbcopy: copies a code" 6 "$(sed -n 2p "$tmp/clip" | tr -d '\n' | wc -c | tr -d ' ')"
fi

# QR code viewers, in order of preference.  qrencode -o- would write a
# PNG; the stand-in writes the URI, and each viewer records what it got.
mkdir -p "$tmp/viewbin"
for viewer in display xv xloadimage; do
    cat > "$tmp/viewbin/$viewer" <<EOF
#!/bin/sh
echo "$viewer \$*" > "$tmp/view"
cat >> "$tmp/view"
EOF
    chmod +x "$tmp/viewbin/$viewer"
done
# On a Mac the QR code is drawn in the terminal: an X11 viewer there
# has no display to show it on.
rm -f "$tmp/view"
out=$(env PATH="$tmp/viewbin:$PATH" OSTYPE=darwin23 DISPLAY=:0 \
    "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" -v demo 2>&1 | quiet)
check "macOS: -v draws the QR code in the terminal" "otpauth://totp/demo?secret=$key&issuer=demo" "$out"
check "macOS: -v leaves X11 viewers alone" no "$(test -e "$tmp/view" && echo yes || echo no)"
# A real viewer later in the order would take over once a stand-in is
# removed, so only test the fallbacks when none is installed.
if command -v display xv xloadimage > /dev/null; then
    viewers=display
else
    viewers="display xv xloadimage"
fi
for viewer in $viewers; do
    rm -f "$tmp/view"
    out=$(env PATH="$tmp/viewbin:$PATH" DISPLAY=:0 "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" -v demo 2>&1)
    case $viewer in
        xloadimage) want="xloadimage stdin" ;;
        *) want="$viewer -" ;;
    esac
    check "-v with $viewer: viewer and arguments" "$want" "$(sed -n 1p "$tmp/view" 2>/dev/null)"
    check "-v with $viewer: URI" "otpauth://totp/demo?secret=$key&issuer=demo" "$(sed -n 2p "$tmp/view" 2>/dev/null)"
    rm "$tmp/viewbin/$viewer"
done
if test "$viewers" != display; then
    out=$(env PATH="$tmp/viewbin:$PATH" DISPLAY=:0 "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" -v demo 2>&1 | quiet)
    check "-v with no viewer: drawn in the terminal" "otpauth://totp/demo?secret=$key&issuer=demo" "$out"
else
    echo "  (a QR code viewer is installed; skipping the viewer fallback tests)"
fi

# A wrong passphrase gives an error, not a code.
for mode in -x -xv; do
    runt 'wrong-passphrase\n' $mode demo
    check "$mode with a wrong passphrase: exit status" 1 "$rc"
    check_contains "$mode with a wrong passphrase: message" "that passphrase doesn't open demo's key" "$out"
    case "$out" in
        *[0-9][0-9][0-9][0-9][0-9][0-9]*|*otpauth*)
            fail "$mode with a wrong passphrase: printed something from the key" "$out"
            ;;
    esac
done

uri="otpauth://totp/Example%3Aalice%40example.com?secret=$key&issuer=Example&digits=8"
runt 'test-passphrase\n' -xc eight <<< "$uri"
check "-xc with URI: exit status" 0 "$rc"
run -x eight
check "-x with 8-digit URI: length" 8 "${#out}"

run -xv eight
check "-xv with URI: prints URI unchanged" "$uri" "$out"
run -xv demo
check "-xv with plain key: builds URI" "otpauth://totp/demo?secret=$key&issuer=demo" "$out"

# A name goes into the URI encoded, or "#", "?" and "&" would cut it short.
for pair in 'r&d #1?:r%26d%20%231%3F' 'Zoë:Zo%C3%AB' '100%+:100%25%2B'; do
    name=${pair%%:*}
    runt 'test-passphrase\n' -xc "$name" <<< "$key"
    run -xv "$name"
    check "-xv with a plain key called $name: the name is encoded" \
        "otpauth://totp/${pair#*:}?secret=$key&issuer=${pair#*:}" "$out"
    rm -f "$tmp/config/ttp/$name.gpg"
done
runt 'test-passphrase\n' -xc spaced <<< "GEZD GNBV GY3T QOJQ"$'\t'"GEZDGNBVGY3TQOJQ"
run -xv spaced
check "-xv with a key typed with blanks: none in the URI" "otpauth://totp/spaced?secret=$key&issuer=spaced" "$out"
rm -f "$tmp/config/ttp/spaced.gpg"

# A new key file is flushed to disk before it takes the key's name.
mkdir -p "$tmp/syncbin"
cat > "$tmp/syncbin/sync" <<EOF
#!/bin/sh
echo "\$*" >> "$tmp/sync-args"
test -e "\$1" && ! test -e "$tmp/config/ttp/synced.gpg" && echo "before it has the key's name" >> "$tmp/sync-args"
EOF
chmod +x "$tmp/syncbin/sync"
PATH="$tmp/syncbin:$PATH" runt 'test-passphrase\n' -xc synced <<< "$key"
check "-xc: flushes the new key file" "$tmp/config/ttp/.synced.gpg.new"$'\n'"before it has the key's name" \
    "$(cat "$tmp/sync-args")"
printf '#!/bin/sh\nexit 1\n' > "$tmp/syncbin/sync"
PATH="$tmp/syncbin:$PATH" runt 'test-passphrase\n' -xc unsynced <<< "$key"
check "-xc when sync fails: the key is saved all the same" "0 yes" \
    "$rc $(test -f "$tmp/config/ttp/unsynced.gpg" && echo yes)"
rm -f "$tmp/config/ttp/synced.gpg" "$tmp/config/ttp/unsynced.gpg"

# ttp's variables must not reach the environment of the programs it
# runs, even when the environment it starts with has variables of the
# same names: bash would then export ttp's too.  These stand-ins record
# their environment, and that they ran.  (The runs are as with -n, where
# ttp holds the passphrase when it runs gpg.  Where gpg asks, ttp holds
# nothing yet.)
mkdir -p "$tmp/envbin" "$tmp/envhome"
cat > "$tmp/envbin/gpg" <<EOF
#!/bin/sh
env >> "$tmp/env-seen"
echo gpg >> "$tmp/env-ran"
exec "$real_gpg" "\$@"
EOF
for tool in qrencode xclip; do
    cat > "$tmp/envbin/$tool" <<EOF
#!/bin/sh
env >> "$tmp/env-seen"
echo $tool >> "$tmp/env-ran"
cat > /dev/null
EOF
done
chmod +x "$tmp/envbin/gpg" "$tmp/envbin/qrencode" "$tmp/envbin/xclip"
printf 'env-passphrase\n' > "$tmp/envtty"
# envrun ARGS...: run ttp with those variables in its environment.
envrun() {
    env PATH="$tmp/envbin:$PATH" XDG_CONFIG_HOME="$tmp/envhome" \
        pass=x newpass=x first=x form=x forms=x passes=x secret=x seed=x key=x code=x \
        uri=x uris=x found=x line=x pasted=x scanned=x answer=x query=x param=x data=x \
        field=x bytes=x acc=x out=x err=x s=x p=x \
        "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/envtty" "$@"
}
printf '%s\n' env-passphrase env-passphrase > "$tmp/envtty"
envrun -xc one <<< "$key" > /dev/null 2>&1
printf 'env-passphrase\n' > "$tmp/envtty"
envrun -xc two <<< "otpauth://totp/Two:me?secret=$key&issuer=Two" > /dev/null 2>&1
envrun -x one > /dev/null 2>&1
DISPLAY=:0 envrun one > /dev/null 2>&1
envrun -xv two > /dev/null 2>&1
envrun -xr one > /dev/null 2>&1
printf '%s\n' "" env-passphrase > "$tmp/envtty"
envrun -xC <<< "otpauth://totp/Three:me?secret=$key&issuer=Three" > /dev/null 2>&1
printf '%s\n' env-passphrase env-passphrase2 env-passphrase2 > "$tmp/envtty"
envrun -xR > /dev/null 2>&1
check "environment: the runs worked" "one.gpg three.gpg two.gpg" "$(cd "$tmp/envhome/ttp" && echo *)"
# The code is in ttp's hands only once gpg has run, so of these three
# it is xclip that would be given it; and qrencode, the URI.
check "environment: gpg, qrencode and xclip all ran" "gpg qrencode xclip " \
    "$(sort -u "$tmp/env-ran" | tr '\n' ' ')"
check "environment: no passphrase, key or URI in it" 0 \
    "$(grep -c -e env-passphrase -e "$key" -e otpauth:// "$tmp/env-seen")"
check "environment: no code in it" 0 "$(grep -c '^code=[0-9]' "$tmp/env-seen")"
# The environment can also have bash export every variable that is set
# from then on (allexport, in SHELLOPTS), whatever its name.  ttp turns
# that off before it sets any.
: > "$tmp/env-seen"
: > "$tmp/env-ran"
# allrun ARGS...: run ttp with that setting in its environment.
allrun() {
    env PATH="$tmp/envbin:$PATH" XDG_CONFIG_HOME="$tmp/envhome" SHELLOPTS=allexport \
        "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/envtty" "$@"
}
printf 'env-passphrase2\n' > "$tmp/envtty"
allrun -xc four <<< "$key" > /dev/null 2>&1
allrun -x one > /dev/null 2>&1
DISPLAY=:0 allrun one > /dev/null 2>&1
allrun -xv two > /dev/null 2>&1
allrun -xr one > /dev/null 2>&1
printf '%s\n' env-passphrase2 env-passphrase3 env-passphrase3 > "$tmp/envtty"
allrun -xR > /dev/null 2>&1
check "environment, with allexport in it: the runs worked" "four.gpg one.gpg three.gpg two.gpg" \
    "$(cd "$tmp/envhome/ttp" && echo *)"
check "environment, with allexport in it: gpg, qrencode and xclip all ran" "gpg qrencode xclip " \
    "$(sort -u "$tmp/env-ran" | tr '\n' ' ')"
check "environment, with allexport in it: no passphrase, key or URI in it" 0 \
    "$(grep -c -e env-passphrase -e "$key" -e otpauth:// "$tmp/env-seen")"
check "environment, with allexport in it: no code in it" 0 "$(grep -c '^code=[0-9]' "$tmp/env-seen")"

# An empty XDG_CONFIG_HOME means ~/.config, as an unset one does.
mkdir -p "$tmp/xdghome/.config/ttp"
: > "$tmp/xdghome/.config/ttp/github.gpg"
check "an empty XDG_CONFIG_HOME means ~/.config" github \
    "$(env XDG_CONFIG_HOME= HOME="$tmp/xdghome" "$BASH" "$ttp" -l 2>&1)"
# A key file put there by hand can have a name that echo would take for
# an option.
: > "$tmp/xdghome/.config/ttp/-n.gpg"
check "-l lists a name that looks like an option of echo" "-n"$'\n'"github" \
    "$(env XDG_CONFIG_HOME= HOME="$tmp/xdghome" "$BASH" "$ttp" -l 2>&1)"

# ttp works in bytes, whatever the locale.  In a UTF-8 locale, bash 5.2
# gives back stray memory for a label like this one, which is not valid
# UTF-8, when it takes the label out of the URI.  (The locale is the one
# found above.)
if test -n "$utf8"; then
    mkdir -p "$tmp/utf8bin"
    printf '#!/bin/sh\ncat "%s"\n' "$tmp/screen" > "$tmp/utf8bin/zbarimg"
    chmod +x "$tmp/utf8bin/zbarimg"
    printf 'QR-Code:otpauth://totp/\305\\c%%2f?secret=%s\n' "$key" > "$tmp/screen"
    echo n > "$tmp/answers"
    for try in 1 2 3; do
        out=$(env PATH="$tmp/utf8bin:$PATH" LC_ALL="$utf8" XDG_CONFIG_HOME="$tmp/utf8home" DISPLAY=:0 \
            "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/answers" -C 2>&1 < /dev/null)
        check_contains "label that isn't valid UTF-8, in a UTF-8 locale (try $try)" \
            $'Import ?\\c/ as c? (Y/n/other name)' "$out"
    done
    : > "$tmp/screen"
    # A passphrase's length is counted in bytes there too, as gpg's own
    # prompt counts it: 128 characters of two bytes each are too many.
    wide=
    for ((i = 0; i < 128; i++)); do
        wide+=$'\303\251'
    done
    # shellcheck disable=SC2016
    check_contains "pass_note in a UTF-8 locale: a passphrase is as long as its bytes" \
        "this passphrase $long_note" \
        "$(env LC_ALL="$utf8" "$BASH" -c 'source "$1"; pass_note "$2"' ttp "$ttp" "$wide" 2>&1)"
else
    echo "  (no UTF-8 locale found; skipping the locale test)"
fi

# With -n, ttp gives gpg the passphrase itself, so that gpg has no need
# of gpg-agent, which can keep a passphrase and answer with it later.
# The modes that save keys always work that way, with -n or without.
# These runs use a GnuPG home of their own, to see that none of them
# starts an agent for it: a code and -v with -n, and the others without
# it.  None has the tests' own setting, so these are the modes as they
# are when ttp is run, each answering ttp's own prompts.
mkdir -p "$tmp/ownhome/gnupg"
chmod 700 "$tmp/ownhome/gnupg"
# own_home ANSWERS ARGS...: run ttp there, typing ANSWERS (with \n
# escapes) at its prompts.
own_home() {
    printf '%b' "$1" > "$tmp/answers"
    shift
    (noagent='' GNUPGHOME=$tmp/ownhome/gnupg keydir=$tmp/ownhome/keys ttydev=$tmp/answers gpgcmd=$real_gpg \
        main "$@" > /dev/null 2>&1)
}
own_home 'pw\npw\n' -xc one <<< "$key"
check "runs with a GnuPG home of their own: -xc without -n" 0 "$?"
own_home 'pw\n' -n -x one
check "runs with a GnuPG home of their own: a code with -n" 0 "$?"
own_home 'pw\n' -n -xv one
check "runs with a GnuPG home of their own: -xv with -n" 0 "$?"
own_home 'pw\n' -xr one
check "runs with a GnuPG home of their own: -xr without -n" 0 "$?"
own_home '\npw\n' -xC <<< "otpauth://totp/Two:me?secret=$key&issuer=Two"
check "runs with a GnuPG home of their own: -xC without -n" 0 "$?"
own_home 'pw\npw2\npw2\n' -xR
check "runs with a GnuPG home of their own: -xR without -n" 0 "$?"
own_home 'pw2\n' -n -x two
check "runs with a GnuPG home of their own: the last one worked" 0 "$?"
own_home 'pw2\n' -n -xr two
check "runs with a GnuPG home of their own: -xr with -n" 0 "$?"
own_home '' -l
# An agent would have made its socket here.  Where gpg can't say where
# that is, or the path is too long for a socket, so that no agent could
# start whatever ttp did, there is nothing to learn.  (gpgconf 2.1.11
# lists every directory whichever is asked for, each after its name,
# with a colon, a comma or a percent sign in it written as %3a, %2c or
# %25.  What is made of that list here is tried, with such a gpgconf,
# on a home that has all three in its name, and "%2c" as well.)
# listed_socket: the path of the agent's socket in such a list.
listed_socket() {
    sed -n 's/^agent-socket://p' | sed -e 's/%3a/:/g' -e 's/%2c/,/g' -e 's/%25/%/g'
}
agent_socket=$(GNUPGHOME=$tmp/ownhome/gnupg gpgconf --list-dirs agent-socket 2> /dev/null)
case "$agent_socket" in
    *$'\n'*)
        agent_socket=$(printf '%s\n' "$agent_socket" | listed_socket)
        mkdir -p "$tmp/o:,%2c"
        out=$(GNUPGHOME="$tmp/o:,%2c" gpgconf --list-dirs agent-socket 2> /dev/null | listed_socket)
        case "$out" in
            "$tmp"/*)
                check "the path of gpg-agent's socket, from gpgconf's list of every directory" \
                    "$tmp/o:,%2c/S.gpg-agent" "$out"
                ;;
            *)
                echo "  (gpgconf names no socket for gpg-agent in the home that it is given; skipping the check of its list of every directory)"
                ;;
        esac
        ;;
esac
if test -n "$agent_socket" && test ${#agent_socket} -lt 100; then
    check "no gpg-agent is started with -n, or by the modes that save keys" no \
        "$(test -e "$agent_socket" && echo yes || echo no)"
else
    echo "  (can't tell where gpg-agent's socket would be; skipping the check that none is started)"
fi

# Without -n, gpg asks for the passphrase itself for a code and for -v,
# as it did for ttp 1.2: ttp hands it none, and asks nothing.  gpg asks
# on the terminal, through gpg-agent, so a stand-in takes its place
# here.  It notes how it was called and what locale it was given, and
# then decrypts with what is in $tmp/typed, as if that had been typed
# at its prompt.
mkdir -p "$tmp/askbin"
cat > "$tmp/askbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        {
            echo "args: \$*"
            echo "locale: LC_ALL=\${LC_ALL-unset} LC_CTYPE=\${LC_CTYPE-unset} LC_MESSAGES=\${LC_MESSAGES-unset}"
        } >> "$tmp/asklog"
        case " \$* " in
            *" --passphrase-fd "*) ;;
            *) exec "$real_gpg" --batch --passphrase-fd 0 "\$@" < "$tmp/typed" ;;
        esac
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/askbin/gpg"
# asks TYPED ARGS...: run ttp with that gpg, TYPED at gpg's prompt, no
# terminal for ttp to ask on, and without the tests' own setting.  Sets
# $out and $rc; $tmp/asklog has what gpg noted, if it was asked to
# decrypt.
asks() {
    printf '%s\n' "$1" > "$tmp/typed"
    shift
    rm -f "$tmp/asklog"
    out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/nowhere/tty gpgcmd=$tmp/askbin/gpg main "$@" 2>&1)
    rc=$?
}
asked() {
    grep '^args: ' "$tmp/asklog" 2> /dev/null
}
asks test-passphrase -x demo
check "without -n: a code, and no terminal needed" "0 6" \
    "$rc $(printf '%s\n' "$out" | tail -n 1 | tr -d '\n' | wc -c | tr -d ' ')"
check "without -n: gpg is handed no passphrase" \
    "args: --pinentry-mode loopback -q --status-fd 6 -d $tmp/config/ttp/demo.gpg" "$(asked)"
# Nor does ttp ask where it could: here it has a terminal, with an
# answer waiting on it.
printf 'test-passphrase\n' > "$tmp/answers"
out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/askbin/gpg main -x demo 2>&1)
check "without -n, with a terminal: ttp doesn't ask" "0 no" \
    "$? $(printf '%s\n' "$out" | grep -q -i 'passphrase' && echo yes || echo no)"
asks test-passphrase -xv demo
check_contains "-xv without -n: shows the key" "otpauth://totp/demo?secret=$key&issuer=demo" "$out"
check "-xv without -n: gpg is handed no passphrase" \
    "args: --pinentry-mode loopback -q --status-fd 6 -d $tmp/config/ttp/demo.gpg" "$(asked)"
# With -n, before or after -x, ttp asks and hands gpg the passphrase.
for flags in "-n -x" "-x -n" "-n -xv"; do
    printf 'test-passphrase\n' > "$tmp/answers"
    rm -f "$tmp/asklog"
    # shellcheck disable=SC2086
    out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/askbin/gpg main $flags demo 2>&1)
    check "$flags: ttp asks, and hands gpg the passphrase" \
        "0 Passphrase:  args: --pinentry-mode loopback -q --batch --passphrase-fd 0 --status-fd 6 -d $tmp/config/ttp/demo.gpg" \
        "$? $(printf '%s\n' "$out" | sed -n 1p) $(asked)"
done
rm -f "$tmp/asklog"
out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/nowhere/tty gpgcmd=$tmp/askbin/gpg main -n -x demo 2>&1)
check "-n with no terminal: exit status" 1 "$?"
check "-n with no terminal: gpg isn't asked to decrypt" "" "$(asked)"
# -r wants the passphrase twice, to decrypt the key and to encrypt it
# again, so there ttp asks without -n too.
cp "$tmp/config/ttp/demo.gpg" "$tmp/config/ttp/askagain.gpg"
printf 'test-passphrase\n' > "$tmp/answers"
rm -f "$tmp/asklog"
out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/askbin/gpg main -xr askagain 2>&1)
check "-xr without -n: ttp asks, hands gpg the passphrase, and encrypts the key again" \
    "0 Passphrase:  Re-encrypted askagain's key. args: --pinentry-mode loopback -q --batch --passphrase-fd 0 --status-fd 6 -d $tmp/config/ttp/askagain.gpg" \
    "$? $(printf '%s\n' "$out" | sed -n 1p) $(printf '%s\n' "$out" | sed -n 2p) $(asked)"
asks test-passphrase -x askagain
check "-xr without -n: the key opens with its passphrase afterwards" "0 6" \
    "$rc $(printf '%s\n' "$out" | tail -n 1 | tr -d '\n' | wc -c | tr -d ' ')"
rm -f "$tmp/config/ttp/askagain.gpg"
# -n changes nothing for the other modes, and is taken with them.
check "-n -l: lists the keys as -l does" "$("$BASH" "$ttp" -l 2>&1)" "$("$BASH" "$ttp" -n -l 2>&1)"
check "-n --version: as --version" "$("$BASH" "$ttp" --version 2>&1)" "$("$BASH" "$ttp" -n --version 2>&1)"
# It is a flag of its own: it doesn't join the letters of another.
out=$("$BASH" "$ttp" -nx demo 2>&1)
check "-nx: usage" "1 usage:" "$? $(printf '%s\n' "$out" | sed -n 1p | cut -d' ' -f1)"
out=$("$BASH" "$ttp" -n 2>&1)
check "-n alone: usage" "1 usage:" "$? $(printf '%s\n' "$out" | sed -n 1p | cut -d' ' -f1)"
check_contains "usage: says what -n is for" "(-n has ttp ask for the passphrase itself where gpg would" "$out"
# Whatever went wrong, ttp says it as it does with -n: gpg's messages
# are read the same way.
asks wrong-passphrase -x demo
check "without -n, a wrong passphrase: called that" "1 $prog: that passphrase doesn't open demo's key" "$rc $out"
# gpg ends in the same words when it had no passphrase to try at all:
# when the question was cancelled (Control-D), and when gpg-agent,
# through which it asks, failed or couldn't be started.  Then it says
# so first, and ttp shows what it said: nobody's passphrase was wrong.
# For the agent, ttp adds what can be done about it.  This stand-in
# says what is in $tmp/gpg-says, and fails as gpg does.
mkdir -p "$tmp/saysbin"
cat > "$tmp/saysbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        cat "$tmp/gpg-says" >&2
        exit 2
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/saysbin/gpg"
# says LINE...: run ttp, without -n, with a gpg that says those lines.
says() {
    printf 'gpg: %s\n' "$@" > "$tmp/gpg-says"
    out=$(noagent='' keydir=$tmp/config/ttp ttydev=$tmp/nowhere/tty gpgcmd=$tmp/saysbin/gpg main -x demo 2>&1)
    rc=$?
}
says "decryption failed: Bad session key"
check "without -n, gpg saying only that the key is wrong: a wrong passphrase" \
    "1 $prog: that passphrase doesn't open demo's key" "$rc $out"
says "cancelled by user" "decryption failed: Bad session key"
check "without -n, the question cancelled: what gpg said, and no wrong passphrase" \
    "1 gpg: cancelled by user|gpg: decryption failed: Bad session key|$prog: couldn't decrypt demo's key|" \
    "$rc $(printf '%s\n' "$out" | tr '\n' '|')"
says "can't connect to the gpg-agent: General error" "problem with the agent: No agent running" \
    "decryption failed: Bad session key"
check "without -n, no gpg-agent: what gpg said, what to do, and no wrong passphrase" \
    "1 gpg: can't connect to the gpg-agent: General error|gpg: problem with the agent: No agent running|gpg: decryption failed: Bad session key|$prog: gpg asks for the passphrase through gpg-agent; with -n first, $prog asks for it itself|$prog: couldn't decrypt demo's key|" \
    "$rc $(printf '%s\n' "$out" | tr '\n' '|')"
says "problem with the agent: Too much data for IPC layer" "decryption failed: Bad session key"
check_contains "without -n, a passphrase too long for gpg-agent: what to do" \
    "$prog: gpg asks for the passphrase through gpg-agent; with -n first, $prog asks for it itself" "$out"
# An agent that doesn't let gpg ask for the passphrase itself, as none
# before GnuPG 2.1.12 does unless it is set to.  These are the words of
# gpg 2.1.11 for it; ttp names the setting.  (Further down, a real
# agent is set so.)
says "setting pinentry mode 'loopback' failed: Not supported" "problem with the agent: Not supported" \
    "decryption failed: No secret key"
check "without -n, an agent that doesn't let gpg ask: what gpg said, the setting, and what else can be done" \
    "1 gpg: setting pinentry mode 'loopback' failed: Not supported|gpg: problem with the agent: Not supported|gpg: decryption failed: No secret key|$prog: gpg-agent isn't set to let gpg ask for the passphrase itself (allow-loopback-pinentry in gpg-agent.conf, which GnuPG before 2.1.12 needs for it); with -n first, $prog asks for it itself|$prog: couldn't decrypt demo's key|" \
    "$rc $(printf '%s\n' "$out" | tr '\n' '|')"
# An agent refuses the same request, whatever it is set to, when gpg
# reaches it through the socket that is for use from another machine
# (as one forwarded over ssh is).  These are gpg's words then, and the
# setting has nothing to do with it: ttp doesn't name it.
says "setting pinentry mode 'loopback' failed: Forbidden" "problem with the agent: Forbidden" \
    "decryption failed: Bad session key"
check "without -n, an agent that is reached from another machine: what gpg said, and what can be done, not the setting" \
    "1 gpg: setting pinentry mode 'loopback' failed: Forbidden|gpg: problem with the agent: Forbidden|gpg: decryption failed: Bad session key|$prog: gpg asks for the passphrase through gpg-agent; with -n first, $prog asks for it itself|$prog: couldn't decrypt demo's key|" \
    "$rc $(printf '%s\n' "$out" | tr '\n' '|')"
# A key file that was changed gives no code.
cp "$tmp/changed.backup" "$tmp/config/ttp/askchanged.gpg"
asks test-passphrase -x askchanged
check "without -n, a changed key file: exit status" 1 "$rc"
check_contains "without -n, a changed key file: message" "$prog: couldn't decrypt askchanged's key" "$out"
check "without -n, a changed key file: no code" no \
    "$(printf '%s\n' "$out" | grep -q '^[0-9]\{6\}$' && echo yes || echo no)"
# gpg isn't asked to decrypt a file that isn't a key file: with gpg-agent
# at hand it could, with a private key.
plain_key > "$tmp/config/ttp/askforeign.gpg"
asks test-passphrase -x askforeign
check "without -n, a foreign key file: exit status" 1 "$rc"
check_contains "without -n, a foreign key file: says why" \
    "$tmp/config/ttp/askforeign.gpg isn't a key file as $prog or 'gpg -c' saves one" "$out"
check "without -n, a foreign key file: gpg isn't asked to decrypt it" "" "$(asked)"
# And only for a legacy key is it told to go on without an integrity
# check.
legacy_key "$tmp/config/ttp/asklegacy.gpg"
asks test-passphrase -x asklegacy
check "without -n, a legacy key: gpg is told to go on without the check" \
    "args: --pinentry-mode loopback -q --ignore-mdc-error --status-fd 6 -d $tmp/config/ttp/asklegacy.gpg" "$(asked)"
check "without -n, a legacy key: a code" "0 6" \
    "$rc $(printf '%s\n' "$out" | tail -n 1 | tr -d '\n' | wc -c | tr -d ' ')"
rm -f "$tmp/config/ttp/askchanged.gpg" "$tmp/config/ttp/askforeign.gpg" "$tmp/config/ttp/asklegacy.gpg"
# gpg takes what is typed at its prompt by the locale's idea of a
# character, so it is given that part of the locale that ttp was
# started in, and the C locale for its messages, which ttp reads.  With
# -n it is given the C locale, as it reads nothing from the terminal.
# (C and POSIX are two names of one locale, which every system has.)
# shellcheck disable=SC2016
ask_main='source "$1"; keydir=$2; gpgcmd=$3; ttydev=$4; shift 4; main "$@"'
# asks_in SETTINGS ARGS...: run ttp as a program of its own with the
# locale variables in SETTINGS and no others, and that gpg; print the
# locale gpg was given.
asks_in() {
    local settings=$1
    shift
    rm -f "$tmp/asklog"
    (
        unset LC_ALL LC_CTYPE LC_MESSAGES LANG
        # shellcheck disable=SC2086,SC2163
        test -z "$settings" || export $settings
        "$BASH" -c "$ask_main" ttp "$ttp" "$tmp/config/ttp" "$tmp/askbin/gpg" "$tmp/tty" "$@" > /dev/null 2>&1
    )
    sed -n 's/^locale: //p' "$tmp/asklog" 2> /dev/null
}
check "without -n, started with LC_ALL: gpg's locale" "LC_ALL=unset LC_CTYPE=POSIX LC_MESSAGES=C" \
    "$(asks_in "LC_ALL=POSIX LC_CTYPE=C LANG=C" -x demo)"
check "without -n, started with LC_CTYPE: gpg's locale" "LC_ALL=unset LC_CTYPE=POSIX LC_MESSAGES=C" \
    "$(asks_in "LC_CTYPE=POSIX LANG=C" -x demo)"
check "without -n, started with LANG: gpg's locale" "LC_ALL=unset LC_CTYPE=POSIX LC_MESSAGES=C" \
    "$(asks_in "LANG=POSIX" -x demo)"
check "without -n, started with no locale: gpg's locale" "LC_ALL=unset LC_CTYPE= LC_MESSAGES=C" \
    "$(asks_in "" -x demo)"
# An LC_ALL that is set to nothing counts as one that isn't set.
check "without -n, started with an empty LC_ALL: gpg's locale" "LC_ALL=unset LC_CTYPE=POSIX LC_MESSAGES=C" \
    "$(asks_in "LC_ALL= LC_CTYPE=POSIX LANG=C" -x demo)"
# Only -n has ttp ask: not a variable of that name in the environment.
check "without -n, noagent in the environment: gpg asks all the same" "LC_ALL=unset LC_CTYPE=POSIX LC_MESSAGES=C" \
    "$(asks_in "noagent=1 LANG=POSIX" -x demo)"
check "with -n: gpg's locale" "LC_ALL=C LC_CTYPE=unset LC_MESSAGES=unset" \
    "$(asks_in "LANG=POSIX" -n -x demo)"
# gnome-keyring can stand in for gpg-agent, and can be set to remember
# what it is given for as long as you are logged in.  ttp warns of that
# where gpg asks, as 1.2 did.
mkdir -p "$tmp/gnomebin2"
cat > "$tmp/gnomebin2/gsettings" <<EOF
#!/bin/sh
cat "$tmp/gnome-setting"
EOF
chmod +x "$tmp/gnomebin2/gsettings"
echo "'session'" > "$tmp/gnome-setting"
PATH=$tmp/gnomebin2:$PATH asks test-passphrase -x demo
check_contains "without -n, GNOME set to remember passphrases: a warning" \
    "WARNING:  gnome-keyring-daemon is not configured to forget passwords." "$out"
echo "'idle'" > "$tmp/gnome-setting"
PATH=$tmp/gnomebin2:$PATH asks test-passphrase -x demo
check "without -n, GNOME set to forget them: no warning" no \
    "$(printf '%s\n' "$out" | grep -q WARNING && echo yes || echo no)"
echo "'session'" > "$tmp/gnome-setting"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(PATH=$tmp/gnomebin2:$PATH noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/askbin/gpg \
    main -n -x demo 2>&1)
check "with -n, GNOME set to remember passphrases: no warning, as nothing is given to it" "0 no" \
    "$? $(printf '%s\n' "$out" | grep -q WARNING && echo yes || echo no)"
# Nor in the modes where ttp asks without -n, or nothing is asked.
cp "$tmp/config/ttp/demo.gpg" "$tmp/config/ttp/gnomer.gpg"
printf 'test-passphrase\n' > "$tmp/answers"
out=$(PATH=$tmp/gnomebin2:$PATH noagent='' keydir=$tmp/config/ttp ttydev=$tmp/answers gpgcmd=$tmp/askbin/gpg \
    main -xr gnomer 2>&1)
check "-xr, GNOME set to remember passphrases: no warning" "0 no" \
    "$? $(printf '%s\n' "$out" | grep -q WARNING && echo yes || echo no)"
rm -f "$tmp/config/ttp/gnomer.gpg"
out=$(PATH=$tmp/gnomebin2:$PATH noagent='' keydir=$tmp/config/ttp ttydev=$tmp/nowhere/tty gpgcmd=$tmp/askbin/gpg \
    main -l 2>&1)
check "-l, GNOME set to remember passphrases: no warning" "0 no" \
    "$? $(printf '%s\n' "$out" | grep -q WARNING && echo yes || echo no)"

# What gpg says when it fails is how ttp tells a wrong passphrase from a
# file that can't be read, and gpg 2.2 says some of it differently from
# the gpg these tests run.  This stand-in answers as gpg 2.2 does to an
# empty passphrase, and when it has no way to decrypt a file at all
# ("no-way").  To "ocb-wrong" it answers as a gpg 2.2 would that
# reported a wrong passphrase for a key file in gpg's newer form where
# it first meets it, at the file's wrapped key.  (By its source, 2.2.27
# doesn't report it there: see decrypt_once in ttp.)  It also records
# the locale it is given when it decrypts.
mkdir -p "$tmp/gpg22bin" "$tmp/gpg22"
cat > "$tmp/gpg22bin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        echo "\${LC_ALL-unset}" >> "$tmp/gpg-locale"
        IFS= read -r passphrase
        case "\$passphrase" in
            '')
                echo "gpg: gcry_kdf_derive failed: Invalid data" >&2
                echo "gpg: decryption failed: No secret key" >&2
                exit 2
                ;;
            ocb-wrong)
                echo "gpg: decryption of the symmetrically encrypted session key failed: Checksum error" >&2
                echo "gpg: decryption failed: No secret key" >&2
                exit 2
                ;;
            no-way)
                echo "gpg: decryption failed: No secret key" >&2
                exit 2
                ;;
        esac
        printf '%s\n' "\$passphrase" | "$real_gpg" "\$@"
        exit
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/gpg22bin/gpg"
# gpg22 ANSWERS ARGS...: run ttp with that gpg and the keys in
# $tmp/gpg22, typing ANSWERS (with \n escapes), setting $out and $rc.
gpg22() {
    printf '%b' "$1" > "$tmp/answers"
    shift
    out=$(keydir=$tmp/gpg22 ttydev=$tmp/answers gpgcmd=$tmp/gpg22bin/gpg main "$@" 2>&1)
    rc=$?
}
gpg22 'pw\npw\n' -xc one <<< "$key"
# An empty passphrase, from Enter pressed too soon, is a wrong one: the
# next try is given, and -R goes on to ask about each key.
gpg22 '\npw\n' -xc two <<< "$key"
check "gpg 2.2, an empty passphrase then the right one: exit status" 0 "$rc"
check "gpg 2.2, an empty passphrase then the right one: called wrong once" 1 \
    "$(printf '%s\n' "$out" | grep -c "that isn't your keys' passphrase")"
gpg22 '\n' -x one
check "gpg 2.2, an empty passphrase: called a wrong passphrase" "$prog: that passphrase doesn't open one's key" \
    "$(printf '%s\n' "$out" | quiet)"
gpg22 '\nnew\nnew\npw\npw\n' -xR
check "gpg 2.2, -xR with no current passphrase given: asks for each key's" "0 Re-encrypted 2 of 2 keys." \
    "$rc $(printf '%s\n' "$out" | tail -n 1)"
gpg22 'ocb-wrong\n' -x one
check "gpg 2.2, a wrong passphrase for a key in gpg's newer form: called that" \
    "$prog: that passphrase doesn't open one's key" "$(printf '%s\n' "$out" | quiet)"
# Any other "decryption failed" is not a wrong passphrase.
gpg22 'no-way\n' -x one
check "gpg can't decrypt a file at all: exit status" 1 "$rc"
check "gpg can't decrypt a file at all: gpg's reason, and not the passphrase" \
    "gpg: decryption failed: No secret key"$'\n'"$prog: couldn't decrypt one's key" "$(printf '%s\n' "$out" | quiet)"
# gpg's messages are in the user's language unless it is told otherwise,
# and ttp's own choice of locale only reaches gpg when LC_ALL was in the
# environment to begin with.  Here it isn't.  (This is ttp -n, which
# hands gpg the passphrase; what gpg is given where it asks for one
# comes above.)
: > "$tmp/gpg-locale"
printf 'new\n' > "$tmp/answers"
# shellcheck disable=SC2016
out=$(unset LC_ALL; LANG=C "$BASH" -c 'source "$1"; keydir=$2 ttydev=$3 gpgcmd=$4; main -n -x one' \
    ttp "$ttp" "$tmp/gpg22" "$tmp/answers" "$tmp/gpg22bin/gpg" 2>&1)
check "with -n, gpg is run in the C locale to decrypt: the run worked" 0 "$?"
check "with -n, gpg is run in the C locale to decrypt" C "$(cat "$tmp/gpg-locale")"

# A shell option in the environment doesn't change what ttp's patterns
# match: with this one, -c would be taken for -C.  (BASHOPTS came with
# bash 4.1: an older bash takes no shell option from it, so there this
# check and the next say nothing of ttp.  It is given with env because
# bash won't assign to it.)
out=$(env BASHOPTS=nocasematch "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/tty" -xc cased 2>&1 <<< "$key")
check "with nocasematch in the environment, -xc is still -xc" "0 yes" \
    "$? $(test -f "$tmp/config/ttp/cased.gpg" && echo yes || echo no)"
rm -f "$tmp/config/ttp/cased.gpg"
# With failglob, a pattern that matches no file is an error, and until
# the first key is saved "*.gpg" matches none: no first key could be.
mkdir -p "$tmp/nokeys/ttp"
printf '%s\n' test-passphrase test-passphrase > "$tmp/answers"
out=$(env BASHOPTS=failglob XDG_CONFIG_HOME="$tmp/nokeys" "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/answers" \
    -xc first 2>&1 <<< "$key")
check "with failglob in the environment, a first key is still saved" "0 yes" \
    "$? $(test -f "$tmp/nokeys/ttp/first.gpg" && echo yes || echo "no: $out")"

# Nor do the settings that bash can be started with from the
# environment (SHELLOPTS): ttp turns off the ones that would change what
# it does.  (allexport is tried above, with the programs that record
# their environment.)
mkdir -p "$tmp/opts/ttp" "$tmp/nocodebin"
gkey "$tmp/opts/ttp/demo.gpg" test-passphrase
# A zbarimg that finds no QR code on the screen, as the real one does
# with this exit status.
printf '#!/bin/sh\nexit 4\n' > "$tmp/nocodebin/zbarimg"
chmod +x "$tmp/nocodebin/zbarimg"
# optrun OPTION ARGS...: run ttp with OPTION in SHELLOPTS, on the one
# key in $tmp/opts, with $tmp/opttty for a terminal.
optrun() {
    local opt=$1
    shift
    env SHELLOPTS="$opt" XDG_CONFIG_HOME="$tmp/opts" "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/opttty" "$@"
}
# With errexit, ttp ended where a command that it expects to fail did:
# before it had said that a passphrase was wrong, and in the middle of
# reading its completion script.
printf 'wrong-passphrase\n' > "$tmp/opttty"
out=$(optrun errexit -x demo 2>&1)
check "with errexit in the environment, a wrong passphrase is still reported" \
    "1 ttp: that passphrase doesn't open demo's key" "$? $(printf '%s\n' "$out" | quiet)"
check "with errexit in the environment, the completion script is still printed" \
    "$(ttp_cmd --completion bash)" "$(optrun errexit --completion bash 2>&1)"
# With nounset it ended at the first variable that isn't set, such as
# WAYLAND_DISPLAY here; with keyword, bash takes the "a=b" among a
# command's arguments away from the command; and in POSIX mode (posix),
# a bash before 5.1 couldn't read ttp at all: process substitution is
# a syntax error to it there.
printf 'test-passphrase\n' > "$tmp/opttty"
for opt in nounset keyword posix; do
    out=$(optrun "$opt" -x demo 2>&1)
    rc=$?
    out=$(printf '%s\n' "$out" | tail -n 1)
    check "with $opt in the environment, a code is still given" "0 6 digits" \
        "$rc $(printf '%s\n' "$out" | sed 's/^[0-9][0-9][0-9][0-9][0-9][0-9]$/6 digits/')"
done
# With noglob no key file is found.
check "with noglob in the environment, the keys are still found" demo "$(optrun noglob -l 2> /dev/null)"
# POSIXLY_CORRECT turns POSIX mode on as well, here for ttp run as it is
# from a shell.
out=$(env POSIXLY_CORRECT=1 XDG_CONFIG_HOME="$tmp/opts" "$BASH" "$ttp" -l 2> /dev/null)
check "with POSIXLY_CORRECT in the environment, ttp still runs" "0 demo" "$? $out"
# With pipefail, a zbarimg that found no QR code made a failure of
# looking at the screen, where ttp goes on to ask for a paste.
out=$(DISPLAY=:0 PATH="$tmp/nocodebin:$PATH" optrun pipefail -C 2>&1 < /dev/null)
check "with pipefail in the environment, -C with no QR code on screen still asks for a paste" \
    "1 Paste otpauth-migration:// or otpauth:// URIs, one per line, then an empty line:"$'\n'"ttp: no keys found" \
    "$? $out"

# A prompt that is stopped by a signal leaves the terminal as it was: the
# exit handler hands stty the state that was saved before the prompt.
# It does that only when the terminal is as such a prompt leaves it,
# taking whole lines and not showing them, and was otherwise before.
# When it shows them, there is nothing to do, nor when it never did.
# When it doesn't take whole lines, another program has it by now, as
# when ttp was stopped at the prompt and is killed from its shell: then
# ttp must not change it, and could not without being stopped for it.
# The terminal here is a FIFO, so that ttp waits
# at the prompt, and stty a stand-in that records what it is asked and
# says what the test would have the terminal be.
mkdir -p "$tmp/sttybin"
cat > "$tmp/sttybin/stty" <<EOF
#!/bin/sh
echo "\$*" >> "$tmp/stty-args"
case "\$1" in
    -g) cat "$tmp/stty-state" ;;
    -a) cat "$tmp/stty-now" ;;
esac
EOF
chmod +x "$tmp/sttybin/stty"
# gpg can be ended at its own prompt without ttp, by a signal sent to it
# alone.  Then it is ttp, as it goes, that puts the terminal back.  This
# stand-in for gpg has the other one report a changed terminal, as
# gpg's prompt changes it, and is then killed.
mkdir -p "$tmp/diesbin"
cat > "$tmp/diesbin/gpg" <<EOF
#!/bin/sh
case " \$* " in
    *" -d "*)
        echo state-now > "$tmp/stty-state"
        kill -KILL \$\$
        ;;
esac
exec "$real_gpg" "\$@"
EOF
chmod +x "$tmp/diesbin/gpg"
echo saved-state > "$tmp/stty-state"
echo 'isig icanon iexten -echo echoe echok -echonl' > "$tmp/stty-now"
: > "$tmp/stty-args"
# (ttp is run as a program of its own for this.  Called from here with
# its settings given for the one call, bash before 5.2 has dropped them
# by the time the exit handler runs.)
out=$(PATH="$tmp/sttybin:$PATH" "$BASH" -c "$ask_main" ttp "$ttp" "$tmp/config/ttp" "$tmp/diesbin/gpg" \
    "$tmp/answers" -x demo 2>&1)
check "gpg killed at its prompt: exit status" 1 "$?"
check_contains "gpg killed at its prompt: ttp says that it couldn't decrypt the key" \
    "ttp: couldn't decrypt demo's key" "$out"
check "gpg killed at its prompt: the terminal is put back as it was" "-g"$'\n'"-a"$'\n'"-g"$'\n'"saved-state" \
    "$(cat "$tmp/stty-args")"
if mkfifo "$tmp/fifo" 2> /dev/null; then
    for now in "left by the prompt" "showing what is typed" "another program's" "as it was before the prompt" \
        "that stty can't read by then" "that is gone by then"; do
        echo saved-state > "$tmp/stty-state"
        case $now in
            that*) rm -f "$tmp/stty-now" ;;
            left*|as*) printf '%s\n' 'speed 38400 baud; line = 0;' 'intr = ^C; eof = ^D;' \
                'isig icanon iexten -echo echoe echok -echonl' > "$tmp/stty-now" ;;
            showing*) printf '%s\n' 'speed 38400 baud; line = 0;' 'intr = ^C; eof = ^D;' \
                'isig icanon iexten echo echoe echok -echonl' > "$tmp/stty-now" ;;
            *) printf '%s\n' 'speed 38400 baud; line = 0;' 'intr = ^C; eof = ^D;' \
                'isig -icanon iexten -echo echoe echok -echonl' > "$tmp/stty-now" ;;
        esac
        : > "$tmp/stty-args"
        # Held open, so that ttp can open it without a writer to wait for.
        exec 9<> "$tmp/fifo"
        PATH="$tmp/sttybin:$PATH" "$BASH" -c "$ttp_main" ttp "$ttp" "$tmp/fifo" -x demo > /dev/null 2> "$tmp/fifo-err" &
        pid=$!
        # Wait for ttp to save the state, then a moment more for it to be
        # reading the passphrase.
        for ((i = 0; i < 100; i++)); do
            grep -q -e -g "$tmp/stty-args" && break
            sleep 0.1 2> /dev/null || sleep 1
        done
        # The prompt changes the terminal, unless it wasn't showing what
        # is typed to begin with (as in a shell inside Emacs).
        case $now in
            as*) ;;
            *) echo state-now > "$tmp/stty-state" ;;
        esac
        sleep 1
        # A terminal that is gone can't be opened again, though ttp
        # still has it open from before.
        case $now in
            *gone*) rm -f "$tmp/fifo" ;;
        esac
        # It should go at once.  If the tests were started with the signal
        # ignored it never will, so it isn't waited for for ever: a second
        # job ends it after five seconds, as in "limited" above and for
        # the same reasons.  (Older bash says on stderr that a job was
        # terminated.)
        #
        # ttp should be at its prompt still.  If it has ended instead,
        # "wait" isn't asked how: other commands have finished since
        # then, after which a bash before 4.3 can answer for another
        # process (see "limited").
        rm -f "$tmp/limited-done"
        if kill -0 "$pid" 2> /dev/null; then
            {
                kill -TERM "$pid"
                (
                    for ((i = 0; i < 50; i++)); do
                        sleep 0.1 || sleep 1
                        test -e "$tmp/limited-done" && exit
                    done
                    kill -KILL "$pid"
                ) > /dev/null &
                timer=$!
                wait "$pid"
                rc=$?
                : > "$tmp/limited-done"
                wait "$timer"
            } 2> /dev/null
        else
            rc="ended before the signal"
        fi
        check "a prompt stopped by a signal, the terminal $now: killed by it" 143 "$rc"
        exec 9>&-
        case $now in
            left*) set -- "-g"$'\n'"-a"$'\n'"-g"$'\n'"saved-state" ;;
            as*) set -- "-g"$'\n'"-a"$'\n'"-g" ;;
            *gone*) set -- "-g" ;;
            *) set -- "-g"$'\n'"-a" ;;
        esac
        check "a prompt stopped by a signal, the terminal $now: what stty was asked" "$1" "$(cat "$tmp/stty-args")"
        # The stand-in complains of the file it can't read, as stty does
        # of a terminal that it can't, and bash of one that it can't
        # open.  ttp passes none of that on.
        case $now in
            that*) check "a prompt stopped by a signal, the terminal $now: ttp says nothing of it" 0 \
                "$(grep -c -e stty -e fifo "$tmp/fifo-err")" ;;
        esac
    done
    mkfifo "$tmp/fifo" 2> /dev/null
else
    echo "  (can't make a FIFO; skipping the test of an interrupted prompt)"
fi

# On a real terminal, which python3 can give these tests: test/terminal.py
# runs a command on one and types at its prompts.
if command -v python3 > /dev/null; then
    echo "Testing ttp on a terminal"
    # on_terminal ARGS...: run test/terminal.py with ARGS, setting $out.
    on_terminal() {
        out=$(python3 "$PWD/test/terminal.py" "$@" 2>&1)
    }
    # With -n, the passphrase is asked for on the terminal, wherever
    # stderr goes, and is not shown as it is typed.
    # shellcheck disable=SC2016
    on_terminal -s 'Passphrase: ' test-passphrase -- "$BASH" -c '"$BASH" "$1" -n -x demo 2> /dev/null' sh "$ttp"
    check_contains "on a terminal, stderr elsewhere: the prompt is shown" "Passphrase: " "$out"
    check "on a terminal: the passphrase is not shown" no \
        "$(printf '%s\n' "$out" | grep -q test-passphrase && echo yes || echo no)"
    check "on a terminal: the code is printed, after a new line" 1 "$(printf '%s\n' "$out" | grep -c '^[0-9]\{6\}$')"
    check_contains "on a terminal: exit status" "[exit 0]" "$out"

    # Without -n it is gpg that asks, through gpg-agent, as it did for
    # ttp 1.2.  This needs an agent, so it has a GnuPG home of its own,
    # with a short path for the agent's socket; where no agent can be
    # started even so, there is nothing to try.  gpg wipes its prompt
    # off the line when it has been answered, so the code comes after
    # the blanks it wipes it with, or on a line of its own when ttp
    # had something to say first.
    #
    # The wrong passphrase is tried first.  With some versions of GnuPG
    # (2.5.24 is one) the agent remembers a passphrase that opened a key
    # and answers with it the next time, so that a wrong one typed after
    # the right one would never be asked for.  One that didn't open the
    # key is not kept: the right one is asked for after it.
    #
    # An agent before GnuPG 2.1.12 lets gpg ask for the passphrase
    # itself only if it is set to allow that, as later ones are from
    # the start: so this one is.
    agenthome=$(mktemp -d /tmp/ttp-agent.XXXXXX) || agenthome=
    test -z "$agenthome" ||
        printf '%s\n' allow-preset-passphrase allow-loopback-pinentry > "$agenthome/gpg-agent.conf"
    if test -n "$agenthome" && GNUPGHOME=$agenthome gpg-connect-agent /bye > /dev/null 2>&1; then
        # With no terminal at all, gpg can't ask.  It says so and
        # stops, and ttp with it.  (python3 starts ttp in a session of
        # its own, which has no terminal.)
        out=$(python3 -c 'import os, sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' \
            env GNUPGHOME="$agenthome" "$BASH" "$ttp" -x demo 2>&1 < /dev/null)
        check "without -n and without a terminal: exit status" 1 "$?"
        check_contains "without -n and without a terminal: gpg says that it has none" "/dev/tty" "$out"
        check_contains "without -n and without a terminal: ttp stops" "ttp: couldn't decrypt demo's key" "$out"
        # Control-D at gpg's prompt cancels the question.  That is no
        # wrong passphrase, though gpg ends as it does for one.
        on_terminal -s 'Enter passphrase: ' $'\004' -- env GNUPGHOME="$agenthome" "$BASH" "$ttp" -x demo
        check "Control-D at gpg's prompt: gpg asked, and says that the question was cancelled" "asked cancelled" \
            "$(printf '%s\n' "$out" | grep -q 'Enter passphrase: ' && echo asked) $(printf '%s\n' "$out" | grep -q -i 'gpg: cancel' && echo cancelled)"
        check_contains "Control-D at gpg's prompt: ttp says that it couldn't decrypt the key" \
            "ttp: couldn't decrypt demo's key" "$out"
        check "Control-D at gpg's prompt: no wrong passphrase" no \
            "$(printf '%s\n' "$out" | grep -q 'that passphrase' && echo yes || echo no)"
        # Control-C there ends gpg and ttp.  gpg leaves the terminal
        # not echoing what is typed, and ttp puts that right as it
        # goes: "-echo" is listed when a terminal doesn't echo.
        # shellcheck disable=SC2016
        on_terminal -s 'Enter passphrase: ' '^C' -- sh -c \
            'trap : INT; env GNUPGHOME="$3" "$1" "$2" -x demo; echo "status $?"; stty -a | tr " ;" "\n\n" | grep -c -x -e -echo; :' \
            sh "$BASH" "$ttp" "$agenthome"
        check_contains "Control-C at gpg's prompt: ends ttp" "status 130" "$out"
        check "Control-C at gpg's prompt: the terminal echoes again" 0 "$(printf '%s\n' "$out" | grep -x '[01]')"
        # The same when ttp's input isn't the terminal: gpg still asks
        # there, and it is the terminal that ttp looks at.
        # shellcheck disable=SC2016
        on_terminal -s 'Enter passphrase: ' '^C' -- sh -c \
            'trap : INT; env GNUPGHOME="$3" "$1" "$2" -x demo < /dev/null; echo "status $?"; stty -a | tr " ;" "\n\n" | grep -c -x -e -echo; :' \
            sh "$BASH" "$ttp" "$agenthome"
        check "Control-C at gpg's prompt, ttp's input elsewhere: ends ttp, and the terminal echoes again" \
            "status 130 0" "$(printf '%s\n' "$out" | grep -o 'status [0-9]*') $(printf '%s\n' "$out" | grep -x '[01]')"
        # A shell that is typed at runs each program as a job of its
        # own (monitor), and passes that on to the scripts it runs after
        # "export SHELLOPTS".  ttp then couldn't put the terminal back:
        # as a job in the background it was stopped for trying.  It
        # turns the setting off as it starts.
        # shellcheck disable=SC2016
        on_terminal -s 'Enter passphrase: ' '^C' -- sh -c \
            'trap : INT; env SHELLOPTS=monitor GNUPGHOME="$3" "$1" "$2" -x demo; echo "status $?"; stty -a | tr " ;" "\n\n" | grep -c -x -e -echo; :' \
            sh "$BASH" "$ttp" "$agenthome"
        check "Control-C at gpg's prompt, with monitor in the environment: ends ttp, and the terminal echoes again" \
            "status 130 0" "$(printf '%s\n' "$out" | grep -o 'status [0-9]*') $(printf '%s\n' "$out" | grep -x '[01]')"
        # Control-\ does nothing there.  It would end gpg, with the
        # terminal left not echoing (and it ended the bash of macOS as
        # well), so ttp has the signal ignored, by itself and by what it
        # runs.  gpg goes on to take an answer: a wrong passphrase
        # here, as an agent that remembers the right one would not ask
        # for it in the checks that follow.
        # shellcheck disable=SC2016
        on_terminal -s 'Enter passphrase: ' $'\034not-the-passphrase' -- sh -c \
            'trap : INT QUIT; env GNUPGHOME="$3" "$1" "$2" -x demo; echo "status $?"; stty -a | tr " ;" "\n\n" | grep -c -x -e -echo; :' \
            sh "$BASH" "$ttp" "$agenthome"
        check_contains "Control-\\ at gpg's prompt, then a wrong passphrase: gpg takes it for the answer" \
            "ttp: that passphrase doesn't open demo's key" "$out"
        check "Control-\\ at gpg's prompt, then a wrong passphrase: ttp ends, and the terminal echoes" \
            "status 1 0" "$(printf '%s\n' "$out" | grep -o 'status [0-9]*') $(printf '%s\n' "$out" | grep -x '[01]')"
        on_terminal -s 'Enter passphrase: ' not-the-passphrase -- env GNUPGHOME="$agenthome" "$BASH" "$ttp" -x demo
        check_contains "on a terminal, without -n, a wrong passphrase: gpg asks" "Enter passphrase: " "$out"
        check_contains "on a terminal, without -n, a wrong passphrase: called that" \
            "ttp: that passphrase doesn't open demo's key" "$out"
        check_contains "on a terminal, without -n, a wrong passphrase: exit status" "[exit 1]" "$out"
        on_terminal -s 'Enter passphrase: ' test-passphrase -- env GNUPGHOME="$agenthome" "$BASH" "$ttp" -x demo
        check_contains "on a terminal, without -n, the right passphrase after a wrong one: gpg asks again" \
            "Enter passphrase: " "$out"
        check "on a terminal, without -n, the right passphrase after a wrong one: the code is printed" "1 no" \
            "$(printf '%s\n' "$out" | grep -c -E '(^| )[0-9]{6}$') $(printf '%s\n' "$out" | grep -q test-passphrase && echo yes || echo no)"
        check_contains "on a terminal, without -n: exit status" "[exit 0]" "$out"

        # With -n, what gpg-agent remembers is of no use.  Some agents
        # hold the passphrase by now, from the check above in which gpg
        # asked for it and it opened the key (those of GnuPG 2.1.11 and
        # 2.5.24 do): then gpg asks for nothing here.  One that asks is
        # handed the passphrase to keep (in hexadecimal, under the name
        # gpg asks for it by: S and the salt in the key file), as an
        # agent that remembers one would have it by now.  (Only then:
        # the agent of 2.1.11 forgets what it remembered when it is
        # handed one this way.)  When the agent then answers gpg with
        # it, ttp needs no passphrase; with -n it asks all the same,
        # and a wrong answer is still wrong.
        on_terminal -s 'Enter passphrase: ' not-the-passphrase -- env GNUPGHOME="$agenthome" "$BASH" "$ttp" -x demo
        case $out in
            *'Enter passphrase: '*)
                salt=$("$real_gpg" --batch --list-only --list-packets "$tmp/config/ttp/demo.gpg" 2> /dev/null |
                    sed -n 's/.*salt \([0-9A-Fa-f]\{16\}\).*/\1/p' | tr abcdef ABCDEF)
                GNUPGHOME=$agenthome gpg-connect-agent \
                    "PRESET_PASSPHRASE S$salt -1 746573742D70617373706872617365" /bye > /dev/null 2>&1
                on_terminal -s 'Enter passphrase: ' not-the-passphrase -- env GNUPGHOME="$agenthome" "$BASH" "$ttp" -x demo
                ;;
        esac
        case $out in
            *'Enter passphrase: '*)
                echo "  (gpg-agent doesn't answer with a passphrase it was given to keep; skipping the test of -n beside one that does)"
                ;;
            *)
                check "on a terminal, without -n, a passphrase that gpg-agent has: the code is printed, unasked" 1 \
                    "$(printf '%s\n' "$out" | grep -c -E '(^| )[0-9]{6}$')"
                on_terminal -s 'Passphrase: ' not-the-passphrase -- env GNUPGHOME="$agenthome" "$BASH" "$ttp" -n -x demo
                check_contains "on a terminal, with -n, a passphrase that gpg-agent has: ttp asks" "Passphrase: " "$out"
                check_contains "on a terminal, with -n, a passphrase that gpg-agent has: a wrong one is called that" \
                    "ttp: that passphrase doesn't open demo's key" "$out"
                check_contains "on a terminal, with -n, a passphrase that gpg-agent has: exit status" "[exit 1]" "$out"
                ;;
        esac
    else
        echo "  (no gpg-agent can be started here; skipping the test of gpg asking for the passphrase)"
    fi
    if test -n "$agenthome"; then
        GNUPGHOME=$agenthome gpgconf --kill gpg-agent > /dev/null 2>&1
    fi

    # An agent that doesn't let gpg ask for the passphrase itself.  One
    # from GnuPG 2.1.12 on is set not to; an older one doesn't know that
    # setting, and is so as it comes.  gpg then can't ask, and ttp
    # names the setting that it takes, and -n, which takes none.
    loophome=$(mktemp -d /tmp/ttp-agent.XXXXXX) || loophome=
    if test -n "$loophome"; then
        echo no-allow-loopback-pinentry > "$loophome/gpg-agent.conf"
        GNUPGHOME=$loophome gpg-connect-agent /bye > /dev/null 2>&1 || : > "$loophome/gpg-agent.conf"
    fi
    if test -n "$loophome" && GNUPGHOME=$loophome gpg-connect-agent /bye > /dev/null 2>&1; then
        on_terminal -- env GNUPGHOME="$loophome" "$BASH" "$ttp" -x demo
        check_contains "on a terminal, an agent that doesn't let gpg ask: ttp names the setting, and -n" \
            "ttp: gpg-agent isn't set to let gpg ask for the passphrase itself (allow-loopback-pinentry in gpg-agent.conf, which GnuPG before 2.1.12 needs for it); with -n first, ttp asks for it itself" "$out"
        check_contains "on a terminal, an agent that doesn't let gpg ask: exit status" "[exit 1]" "$out"
        on_terminal -s 'Passphrase: ' test-passphrase -- env GNUPGHOME="$loophome" "$BASH" "$ttp" -n -x demo
        check "on a terminal, an agent that doesn't let gpg ask: -n gives the code all the same" "1 1" \
            "$(printf '%s\n' "$out" | grep -c -E '^[0-9]{6}$') $(printf '%s\n' "$out" | grep -c -F '[exit 0]')"
    else
        echo "  (no gpg-agent can be started here; skipping the test of one that doesn't let gpg ask)"
    fi
    if test -n "$loophome"; then
        GNUPGHOME=$loophome gpgconf --kill gpg-agent > /dev/null 2>&1
        rm -rf "$loophome"
        loophome=
    fi

    # Control-C at ttp's own prompt ends ttp, and what is typed next
    # shows again.  The shell that runs ttp here catches the signal, to
    # go on and ask the terminal whether it echoes: "-echo" is listed
    # when not.
    # shellcheck disable=SC2016
    on_terminal -s 'Passphrase: ' '^C' -- sh -c \
        'trap : INT; "$1" "$2" -n -x demo; echo "status $?"; stty -a | tr " ;" "\n\n" | grep -c -x -e -echo; :' \
        sh "$BASH" "$ttp"
    check_contains "Control-C at ttp's prompt: ends ttp" "status 130" "$out"
    check "Control-C at ttp's prompt: the terminal echoes again" 0 "$(printf '%s\n' "$out" | grep -x '[01]')"

    # ttp says on stderr that a passphrase needs -n, once the key is
    # saved under it.  Where stderr is a pipe that nothing reads any
    # more, that is lost, and isn't said on stdout in its place; the key
    # is saved all the same, and ttp doesn't fail.  (On a terminal, ttp
    # asks there and not on stderr.)
    if test -p "$tmp/deaf"; then
        # shellcheck disable=SC2016
        on_terminal -s 'New passphrase: ' '?' -s 'Repeat passphrase: ' '?' -- env XDG_CONFIG_HOME="$tmp/deafdir" \
            "$BASH" -c 'exec 8<> "$2" 9> "$2" 8<&-; printf "%s\n" "$3" | "$BASH" "$1" -xc first 2>&9' \
            sh "$ttp" "$tmp/deaf" "$key"
        check "-xc on a terminal, a passphrase that needs -n, stderr a pipe that nothing reads: no failure, no note on stdout, and the key is saved" \
            "1 0 $key" \
            "$(printf '%s\n' "$out" | grep -c -F '[exit 0]') $(printf '%s\n' "$out" | grep -c -F 'put -n first') $(gopens "$tmp/deafdir/ttp/first.gpg" '?')"
    fi

    # A key typed at -C's prompt ends at an empty line, and the question
    # about it is asked, and answered, on the terminal.
    on_terminal -t 'then an empty line:' "$github_me" -t 'issuer=GitHub' '' -t '(Y/n/other name) ' n \
        -- "$BASH" "$ttp" -xC
    check_contains "-xC typed at a terminal: an empty line ends the URIs" "Import GitHub:me as github? (Y/n/other name) " "$out"
    check_contains "-xC typed at a terminal: the answer is read" "Nothing to import." "$out"
    check_contains "-xC typed at a terminal: exit status" "[exit 0]" "$out"

    # An export that was cut short when pasted, here just after its
    # first key, where what is left reads as a smaller export: at a
    # terminal that is refused, and ttp says to pipe it in.
    on_terminal -t 'then an empty line:' "${export_two_raw:0:111}" -t "${export_two_raw:91:20}" '' \
        -- "$BASH" "$ttp" -xC
    check_contains "-xC, a cut export typed at a terminal: refused" \
        "bad Google Authenticator export: its end is missing" "$out"
    check_contains "-xC, a cut export typed at a terminal: says to pipe it in" \
        "nothing was imported; if a long line was cut short when pasted, pipe it in instead" "$out"
    check_contains "-xC, a cut export typed at a terminal: exit status" "[exit 1]" "$out"
    on_terminal -t 'authenticator key: ' "${export_two_raw:0:111}" -- "$BASH" "$ttp" -xc cutkey
    check_contains "-xc, a cut export typed at a terminal: refused" \
        "bad Google Authenticator export: its end is missing" "$out"
    check_contains "-xc, a cut export typed at a terminal: says to pipe it in" \
        "pipe it in instead (on macOS: pbpaste | ttp -c cutkey)" "$out"
    check "-xc, a cut export typed at a terminal: no file" no \
        "$(test -e "$tmp/config/ttp/cutkey.gpg" && echo yes || echo no)"

    # With no standard input at all, -C says there are no keys: it
    # doesn't wait for some.
    # shellcheck disable=SC2016
    on_terminal -- "$BASH" -c '"$BASH" "$1" -xC <&-' sh "$ttp"
    check_contains "-xC with its standard input closed: says there are no keys" "ttp: no keys found" "$out"
    check_contains "-xC with its standard input closed: exit status" "[exit 1]" "$out"

    # A socket for standard input, which is what some shells make a
    # pipe of, is input handed over, like a pipe: read to its end.
    # shellcheck disable=SC2016
    on_terminal -t '(Y/n/other name) ' n -t '(Y/n/other name) ' n -- python3 -c '
import os, socket, sys
ours, theirs = socket.socketpair()
if os.fork() == 0:
    theirs.close()
    ours.sendall(sys.argv[1].encode())
    os._exit(0)
ours.close()
os.dup2(theirs.fileno(), 0)
os.execvp(sys.argv[2], sys.argv[2:])' "$github_me"$'\n\n'"$bank_me"$'\n' "$BASH" "$ttp" -xC
    check_contains "-xC with a socket for its standard input: reads past an empty line" \
        "Import Bank:me as bank? (Y/n/other name) " "$out"
    check "-xC with a socket for its standard input: no URIs are asked for" no \
        "$(printf '%s\n' "$out" | grep -q 'Paste ' && echo yes || echo no)"

    # -c asks which code to use on the terminal too.
    mkdir -p "$tmp/termbin"
    printf '#!/bin/sh\necho "QR-Code:%s"\n' "$qr_a" > "$tmp/termbin/zbarimg"
    chmod +x "$tmp/termbin/zbarimg"
    # shellcheck disable=SC2016
    on_terminal -t 'Use A:alice? (y) ' n -t 'authenticator key: ' '' \
        -- env PATH="$tmp/termbin:$PATH" DISPLAY=:0 "$BASH" -c '"$BASH" "$1" -c termkey 2> /dev/null' sh "$ttp"
    check_contains "-c with a code on screen, stderr elsewhere: the question is asked on the terminal" \
        "Use A:alice? (y) " "$out"
    check_contains "-c with a code on screen, stderr elsewhere: the answer is read" "Aborted." "$out"

    # With the URIs piped in, the questions still go to the terminal,
    # also when stderr doesn't.
    # shellcheck disable=SC2016
    on_terminal -t '(Y/n/other name) ' n -- "$BASH" -c 'printf "%s\n" "$2" | "$BASH" "$1" -xC 2> /dev/null' \
        sh "$ttp" "$github_me"
    check_contains "-xC piped, on a terminal: the question is asked there" "Import GitHub:me as github? (Y/n/other name) " "$out"
    check "-xC piped, on a terminal: no URIs are asked for" no \
        "$(printf '%s\n' "$out" | grep -q 'Paste ' && echo yes || echo no)"
    check_contains "-xC piped, on a terminal: the answer is read" "Nothing to import." "$out"

    # -l gives a terminal names that can't act on it.
    mkdir -p "$tmp/lsdir/ttp"
    : > "$tmp/lsdir/ttp/"$'evil\033[2J.gpg'
    on_terminal -- env XDG_CONFIG_HOME="$tmp/lsdir" "$BASH" "$ttp" -l
    check_contains "-l to a terminal: a name is shown without its control characters" "evil?[2J" "$out"
    case "$out" in
        *$'\033'*) fail "-l to a terminal: an escape reached it" ;;
    esac
    # It is where the names go that counts, not where the messages do:
    # into a pipe they go as they are, with the terminal all around.
    # shellcheck disable=SC2016
    on_terminal -- env XDG_CONFIG_HOME="$tmp/lsdir" "$BASH" -c '"$BASH" "$1" -l | tr "\033" "E"' sh "$ttp"
    check_contains "-l into a pipe, on a terminal: the name as it is" "evilE[2J" "$out"
else
    echo "  (python3 not found; skipping the tests on a terminal)"
fi

########################################################################
# Tab completion, for service names in a key directory of its own.

echo "Testing tab completion"
run --completion fish
check "--completion fish: exit status" 1 "$rc"
check_contains "--completion fish: message" "no completion for 'fish': use bash or zsh" "$out"

mkdir -p "$tmp/comp/ttp" "$tmp/comp/ttp/folder.gpg" "$tmp/nokeys-home"
for name in github gitlab "my bank" work; do
    : > "$tmp/comp/ttp/$name.gpg"
done
: > "$tmp/comp/ttp/.github.gpg.new"
comp_home=$tmp/comp

run --completion bash
check "--completion bash: exit status" 0 "$rc"
eval "$("$BASH" "$ttp" --completion bash)"
check_contains "bash completion: registered for ttp" "_ttp ttp" "$(complete -p ttp)"
# tab WORDS...: print what bash offers to complete the last of WORDS in
# "ttp WORDS", with the keys in $comp_home.
tab() {
    COMP_WORDS=(ttp "$@")
    COMP_CWORD=$#
    COMPREPLY=()
    XDG_CONFIG_HOME=$comp_home _ttp
    echo "${COMPREPLY[*]}"
}
check "tab: service names" 'github gitlab my\ bank work' "$(tab '')"
check "tab: names with a prefix" 'github gitlab' "$(tab git)"
check "tab: a name with a space is quoted" 'my\ bank' "$(tab my)"
check "tab: after a quoted space" 'my\ bank' "$(tab 'my\ b')"
check "tab: flags" '-n -x -c -v -r -R -C -l --version --completion' "$(tab -)"
check "tab: long flags" '--version --completion' "$(tab --)"
check "tab: names after -v" 'github gitlab' "$(tab -v git)"
check "tab: names after -xr" 'work' "$(tab -xr w)"
check "tab: nothing after -c, which needs a new name" '' "$(tab -c g)"
check "tab: nothing after -l" '' "$(tab -l '')"
check "tab: nothing after a service" '' "$(tab github '')"
check "tab: names after -x" 'github gitlab my\ bank work' "$(tab -x '')"
check "tab: flags after -x" '-n -c -v -r -R -C -l' "$(tab -x -)"
check "tab: names after -x -v" 'github gitlab' "$(tab -x -v g)"
check "tab: names after -n" 'github gitlab my\ bank work' "$(tab -n '')"
check "tab: flags after -n" '-x -c -v -r -R -C -l' "$(tab -n -)"
check "tab: flags after -n -x" '-c -v -r -R -C -l' "$(tab -n -x -)"
check "tab: flags after -x -n" '-c -v -r -R -C -l' "$(tab -x -n -)"
check "tab: names after -n -x" 'work' "$(tab -n -x w)"
check "tab: names after -x -n -v" 'github gitlab' "$(tab -x -n -v g)"
check "tab: shells after --completion" 'bash zsh' "$(tab --completion '')"
check "tab: no keys" '' "$(comp_home=$tmp/nowhere tab '')"
check "tab: without XDG_CONFIG_HOME, ~/.config" 'github' \
    "$(unset XDG_CONFIG_HOME; HOME=$tmp/nokeys-home; mkdir -p "$HOME/.config/ttp";
       : > "$HOME/.config/ttp/github.gpg"; COMP_WORDS=(ttp g); COMP_CWORD=1; _ttp; echo "${COMPREPLY[*]}")"
check "tab: with an empty XDG_CONFIG_HOME, ~/.config" 'github' \
    "$(XDG_CONFIG_HOME=; HOME=$tmp/nokeys-home; COMP_WORDS=(ttp g); COMP_CWORD=1; _ttp; echo "${COMPREPLY[*]}")"
# A key file may be a link to one kept elsewhere.
mkdir -p "$tmp/linkcomp/ttp"
: > "$tmp/linkcomp/ttp/real.gpg"
ln -s "$tmp/linkcomp/ttp/real.gpg" "$tmp/linkcomp/ttp/linked.gpg"
check "tab: a link to a key file" 'linked real' "$(comp_home=$tmp/linkcomp tab '')"

if command -v zsh > /dev/null; then
    "$BASH" "$ttp" --completion zsh > "$tmp/ttp.zsh"
    check "zsh completion: valid zsh" 0 "$(zsh -n "$tmp/ttp.zsh"; echo $?)"
    # ztab WORDS...: print, separated by |, what the zsh completion offers
    # for the last of WORDS in "ttp WORDS".  zsh's compadd and _describe
    # are replaced by functions that record what they're given (zsh
    # itself then keeps those matching what's typed).
    ztab() {
        # shellcheck disable=SC2016
        XDG_CONFIG_HOME=$comp_home zsh -f -c '
            typeset -a got
            compdef() { : }
            compadd() { if [[ $1 == -a ]]; then got+=(${(P)2}); else got+=("$@"); fi }
            _describe() { got+=(${${(P)4}%%:*}) }
            source "$1"
            shift
            words=(ttp "$@")
            CURRENT=$(( $# + 1 ))
            PREFIX=${@[-1]}
            _ttp
            print -r -- ${(j:|:)got}' zsh "$tmp/ttp.zsh" "$@"
    }
    check "zsh tab: service names" 'github|gitlab|my bank|work' "$(ztab '')"
    check "zsh tab: flags" '-c|-v|-r|-R|-C|-l|-n|-x|--version|--completion' "$(ztab -)"
    check "zsh tab: names after -v" 'github|gitlab|my bank|work' "$(ztab -v g)"
    check "zsh tab: names after -xr" 'github|gitlab|my bank|work' "$(ztab -xr w)"
    check "zsh tab: nothing after -c" '' "$(ztab -c g)"
    check "zsh tab: nothing after a service" '' "$(ztab github '')"
    check "zsh tab: names after -x" 'github|gitlab|my bank|work' "$(ztab -x '')"
    check "zsh tab: flags after -x" '-c|-v|-r|-R|-C|-l|-n' "$(ztab -x -)"
    check "zsh tab: names after -x -r" 'github|gitlab|my bank|work' "$(ztab -x -r '')"
    check "zsh tab: names after -n" 'github|gitlab|my bank|work' "$(ztab -n '')"
    check "zsh tab: flags after -n" '-c|-v|-r|-R|-C|-l|-x' "$(ztab -n -)"
    check "zsh tab: flags after -n -x" '-c|-v|-r|-R|-C|-l' "$(ztab -n -x -)"
    check "zsh tab: flags after -x -n" '-c|-v|-r|-R|-C|-l' "$(ztab -x -n -)"
    check "zsh tab: names after -n -x -v" 'github|gitlab|my bank|work' "$(ztab -n -x -v '')"
    check "zsh tab: shells after --completion" 'bash|zsh' "$(ztab --completion '')"
    check "zsh tab: no keys" '' "$(comp_home=$tmp/nowhere ztab '')"
    check "zsh tab: a link to a key file" 'linked|real' "$(comp_home=$tmp/linkcomp ztab '')"
    check "zsh tab: with an empty XDG_CONFIG_HOME, ~/.config" 'github' \
        "$(HOME=$tmp/nokeys-home comp_home='' ztab '')"
else
    echo "  (zsh not found; skipping zsh completion tests)"
fi

########################################################################
# Cross-check against oathtool, an independent TOTP implementation, when
# it is installed.

if command -v oathtool > /dev/null; then
    echo "Comparing with oathtool"
    for ((n = 0; n < 50; n++)); do
        len=$(( (RANDOM % 8 + 1) * 8 ))
        secret=
        for ((i = 0; i < len; i++)); do
            secret+=${b32chars:RANDOM % 32:1}
        done
        time=$(( RANDOM * RANDOM ))
        case $(( n % 3 )) in
            0) digits=6 period=30 ;;
            1) digits=8 period=30 ;;
            2) digits=6 period=60 ;;
        esac
        # An older oathtool (2.6.1, for one) takes the algorithm's name
        # in small letters only.
        case $(( n % 4 )) in
            0|1) algorithm=SHA1 mode=sha1 ;;
            2) algorithm=SHA256 mode=sha256 ;;
            3) algorithm=SHA512 mode=sha512 ;;
        esac
        want=$(oathtool --totp="$mode" -b -d "$digits" -s "${period}s" -N "@$time" "$secret")
        got=$(echo "otpauth://totp/x?secret=$secret&digits=$digits&period=$period&algorithm=$algorithm" | totp "$time")
        check "oathtool: $secret, $algorithm, digits=$digits, period=$period, time=$time" "$want" "$got"
    done
else
    echo "  (oathtool not found; skipping comparison)"
fi

########################################################################

echo
echo "bash $BASH_VERSION: $((tests - failures)) of $tests checks passed"
test "$failures" -eq 0
