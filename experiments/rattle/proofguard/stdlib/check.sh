# Run inside one networkless checker. No candidate data is a shell argument.
set -euo pipefail
cd /bench/lab
read -r size
spec=()
if (( size > 0 )); then
    head -c "$size" > /tmp/Spec.antt
    spec=(--spec Lib.antt=/tmp/Spec.antt)
fi
cat > /tmp/main.rt
printf '%s\n' 'pub from RattleIntegers.Proofs.Integer use integers as default_tactic' > /tmp/Lib.antt
read -ra libs <<< "core os access global alloc heap std"
read -ra logic <<< "$(tr '\n' ' ' < args)"
check() {
    local step=$1
    shift
    /bench/toolchain/bin/rattle "$step" --threads 2 --crate-name proofguard \
        --logic-hashes hashes "${logic[@]}" --checked-logic cache "$@" >/tmp/diagnostic 2>&1 ||
        {
            # A long list of hypotheses can precede the failed clause. Keep
            # the named goals in the bounded diagnostic before that context.
            {
                LC_ALL=C grep -aE -m 6 '^[[:space:]]*goal ' /tmp/diagnostic | cut -b 1-240 || true
                head -c 6144 /tmp/diagnostic
            } >&2
            exit 1
        }
}
unpack() {
    /zstd -qd -c "/standard/$1.zst" >"/tmp/$1"
}
verify_files() {
    (cd /tmp && sha256sum --strict -c --status -)
}
# CONTRACT_DIGESTS
incs=()
for c in "${libs[@]}"; do
    for suffix in contracts rti rtc; do unpack "$c.$suffix"; done
    cp /standard/contracts.below /tmp/"$c".contracts.below
    incs+=(--contracts "/tmp/$c.contracts" --interface "/tmp/$c.rti" --codegen-interface "/tmp/$c.rtc")
done
verify_files <<< "$contracts"
check theorem --output /tmp/result.thm --library-crates core,os,access,global,alloc,heap,std \
    "${incs[@]}" "${spec[@]}" --antt Lib.antt=/tmp/Lib.antt /tmp/main.rt
# Keep the two large inputs out of memory at the same time.
for c in "${libs[@]}"; do unlink "/tmp/$c.contracts"; done
thms=()
for c in "${libs[@]}"; do
    unpack "$c.theorem"
    thms+=("/tmp/$c.theorem")
done
verify_files <<< "$theorems"
check verdict --output /tmp/run "${thms[@]}" /tmp/result.thm
test "$(stat -c %s /tmp/run)" -le 4194304
cat /tmp/run
