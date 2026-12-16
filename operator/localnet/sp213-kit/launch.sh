#!/bin/bash
# Attempts 20/21: admit-gated single launch of one sealed OP-05 part. No retry, no second launch.
# Attempt 34 (F33 inventory, Pre10 F34-06): both scans fail closed (build/sp213-kit/c34/kitlib.py, test_kitlib.py). A
# scan that does not complete refuses; a process whose command line cannot be read, or is incomplete (no
# terminating NUL), counts as running unless its /proc entry is gone (ENOENT); the socket tables are taken only as
# complete records (newline-terminated, header, every row of the kernel's form).
# Usage: launch.sh SCRATCH ATTEMPT ASSEMBLY(c22nNN) F1_MODE   (all other values are read from attempt-N/SEALED.txt)
set -u
# The programme root is required from the environment; unset or empty refuses (no default).
[[ -n "${DRWA_PROGRAMME_ROOT:-}" ]] || { echo PROGRAMME_ROOT_UNSET; exit 2; }
cd "$DRWA_PROGRAMME_ROOT" || exit 2
S=$1 ATTEMPT=$2 N=$3 F1_MODE=$4
EV=evidence/f_lanes/f1-sp213-localnet-20261207/attempt-$ATTEMPT
TOP=evidence/f_lanes/f1-sp213-localnet-20261207/ADMIT.txt
A=build/$N
D=build/claude-sp213-composed-20261207/operator/localnet/package
[[ "$(grep -c '' "$EV/SEALED.txt")" == 5 && "$(grep -m1 '^package_path=' "$EV/SEALED.txt")" == "package_path=$A" ]] || { echo SEALED_UNREADABLE; exit 2; }
WANT=$(grep -m1 '^manifest_sha256=' "$EV/SEALED.txt" | cut -d= -f2)
NATIVE=$(grep -m1 '^native_identity=' "$EV/SEALED.txt" | cut -d= -f2)
read -r LO HI TARGET < <(python3 -I -B -c "import json,sys; c=json.load(open(sys.argv[1]))['clock']; g=c['genesis_start']; w=c['operator_window']; ok=type(g) is int and g>0 and type(w) is list and w==[g-240,g-15]; print(w[0],w[1],g-60) if ok else sys.exit(2)" "$A/manifest.json")
[[ "$LO" =~ ^[0-9]+$ && "$HI" =~ ^[0-9]+$ && "$TARGET" =~ ^[0-9]+$ && ${#WANT} == 64 && ${#NATIVE} == 64 ]] || { echo SEALED_UNREADABLE; exit 2; }
stamp() { date --iso-8601=seconds; }
status() { echo "$(stamp) $1" >> "$EV/launch.status"; echo "$(stamp) $1"; }
until [[ -f "$EV/ADMIT.txt" ]]; do
  if (( $(date +%s) >= LO )); then echo "$(stamp) NOT_ADMITTED (no ADMIT.txt by window open)"; exit 3; fi
  sleep 3
done
echo "$(stamp) ADMIT.txt present"
fail=""
cmp -s "$EV/ADMIT.txt" "$TOP" || fail="$fail attempt-19/ADMIT.txt differs from top-level ADMIT.txt;"
admitted=$(grep -m1 '^manifest_sha256=' "$EV/ADMIT.txt" | cut -d= -f2)
actual=$(sha256sum "$A/manifest.json" | cut -d' ' -f1)
[[ "$admitted" == "$WANT" && "$actual" == "$WANT" ]] || fail="$fail manifest admitted=$admitted actual=$actual;"
running=$(python3 -I -B build/sp213-kit/c34/kitlib.py processes build/c22n*
) || fail="$fail process scan did not complete;"
[[ -z "$running" ]] || fail="$fail processes already running with a build/c22n* path: $running;"
# Coordinator: no localnet process at all (any listener on a sealed localnet port), and F1's SP2-10 D16
# window, if sealed, ends >= 15 min before ours opens.
listening=$(python3 -I -B build/sp213-kit/c34/kitlib.py listening "$A/manifest.json"
) || fail="$fail listening-port scan did not complete;"
[[ -z "$listening" ]] || fail="$fail localnet ports already listening: $listening;"
f1=$(python3 -I -B build/sp213-kit/c34/f1window.py "$PWD" "$LO" "$HI" "$F1_MODE") || fail="$fail $f1;"
echo "$(stamp) $f1" >> "$EV/admission.status"
if [[ -n "$fail" ]]; then echo "$(stamp) ADMISSION_MISMATCH:$fail" | tee -a "$EV/admission.status"; exit 4; fi
sha256sum "$EV/ADMIT.txt" "$TOP" > "$EV/admission-file.sha256" || { echo "$(stamp) ADMISSION_RECORD_FAILED" | tee -a "$EV/admission.status"; exit 4; }
now=$(date +%s); (( LO > now )) && sleep $((LO - now))
if (( $(date +%s) > HI )); then echo "$(stamp) WINDOW_CLOSED before launch" | tee -a "$EV/admission.status"; exit 5; fi
echo "$(stamp) ADMISSION_MATCH" >> "$EV/admission.status"
PYTHONDONTWRITEBYTECODE=1 python3 "$D/staged-window.py" complete "$A" > "$S/complete.log" 2>&1; rc=$?
echo $rc > "$EV/complete.exit"; [[ $rc == 0 ]] || { status "COMPLETE_EXIT_$rc"; exit 6; }
bash "$D/run.sh" preflight "$A" build/$N-preflight > "$S/preflight.log" 2>&1; rc=$?
echo $rc > "$EV/preflight.exit"; [[ $rc == 0 ]] || { status "PREFLIGHT_EXIT_$rc"; exit 7; }
now=$(date +%s)
if (( now > TARGET )); then echo "$(stamp) GENESIS_MINUS_60_TARGET_MISSED" | tee -a "$EV/admission.status"; exit 5; fi
if (( TARGET > now )); then sleep $((TARGET - now)) || { echo "$(stamp) LAUNCH_WAIT_INTERRUPTED" | tee -a "$EV/admission.status"; exit 5; }; fi
now=$(date +%s)
if (( now < TARGET || now > HI )); then echo "$(stamp) WINDOW_CLOSED before session" | tee -a "$EV/admission.status"; exit 5; fi
status SESSION_INVOKED
DRWA_PROGRAMME_ROOT="$PWD" bash "$D/run.sh" session "$A" build/$N-session "$NATIVE" > "$S/session.log" 2>&1; rc=$?
echo $rc > "$EV/session.exit"; status "SESSION_EXIT_$rc"
exit 0
