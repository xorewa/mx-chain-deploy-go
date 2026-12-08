#!/bin/bash
# Attempt 33 (coordinator 8 Dec 05:12, 07:57; F32-01: P09 PASS required, an assembly failing it is recorded and not sealed;
# 11:20 after the machine restart: the kit lives in build/sp213-kit, never in /tmp): assemble the composed fault (a new
# c22nNN each, never reused) until the composed dry preflight shows P01-P05, P08, P09, P11, P12, P14, P15, P16 PASS and
# P06, P07, P10 LIVE and the window opens no earlier than LO_MIN; record every assembly; seal only that one.
# Attempt 34 (Pre10 F34-06): every step's status is checked. A calibration step that fails, or a dry preflight record
# that is not complete, stops before assembling; the real-package tests gate the seal (exit 0, OK, none skipped:
# kitlib.real_tests_ok); the seal's own exit status is this script's. Pre10 F35-04/05: the F1 windows through
# kitlib.f1_windows (f1end, f1window.py: strict listing); the real-package tests verbose everywhere (one record per test).
# Usage: build-composed.sh ATTEMPT COMMIT LO_MIN LO_MIN_BASIS F1_MODE FIRST_N LAST_N [CAL]
set -u
ATTEMPT=$1 COMMIT=$2 LO_MIN=$3 BASIS=$4 F1_MODE=$5 FIRST=$6 LAST=$7 CAL=${8:-build/c22n40}
# The programme root is required from the environment; unset or empty refuses (no default).
[[ -n "${DRWA_PROGRAMME_ROOT:-}" ]] || { echo PROGRAMME_ROOT_UNSET; exit 2; }
cd "$DRWA_PROGRAMME_ROOT" || exit 2
S=build/sp213-kit/c$ATTEMPT
P=build/claude-sp213-composed-20261207/operator/localnet/package
EV=evidence/f_lanes/f1-sp213-localnet-20261207/attempt-$ATTEMPT
[[ "$(git -C build/claude-sp213-composed-20261207 rev-parse HEAD)" == $COMMIT ]] || { echo HEAD_DIFFERS; exit 2; }
dirty=$(git -C build/claude-sp213-composed-20261207 status --porcelain) || { echo WORKTREE_UNREADABLE; exit 2; }
[[ -z "$dirty" ]] || { echo WORKTREE_DIRTY; exit 2; }
[[ ! -e "$EV/SEALED.txt" ]] || { echo ALREADY_SEALED; exit 2; }
# The suite results recorded for the seal are this commit's own: the part file names it, else nothing is assembled.
grep -q "^$COMMIT " "$S/runner-tests.part1c" 2>/dev/null || { echo RUNNER_TESTS_NOT_OF_THIS_COMMIT; exit 2; }
mkdir -p -m 700 "$EV" "$S" "$S/cal"
[[ -f "$EV/assemblies.tsv" ]] || printf 'assembly\tmanifest_sha256\tP15\trequired_pass_and_live\tpair\twindow_open_ok\treal_tests_ok\tdry_preflight\n' > "$EV/assemblies.tsv"
for n in $(seq $FIRST $LAST); do
  A=build/c22n$n
  [[ -e $A ]] && { echo "skip $A (exists)"; continue; }
  # The window opens about 675 s after the assembly starts (c22n17-c22n20: 675-687 s); assemble no earlier than
  # LO_MIN - 660 s, so that the window cannot open before LO_MIN by that measure. The seal checks the real value.
  # Every sealed F1 D16 window ends >= 900 s before ours opens (after mode), re-read each minute while waiting;
  # unreadable: refused.
  while true; do
    if [[ $F1_MODE == after ]]; then
      f1end=$(python3 -I -B $S/kitlib.py f1end "$PWD/evidence/f_lanes/f1-sp210-d16-count-20261207"
) || { echo "F1 windows unreadable"; exit 3; }
      if (( f1end + 900 > LO_MIN )); then
        LO_MIN=$((f1end + 900)); BASIS="$BASIS; moved to $LO_MIN = the latest F1 D16 window end + 900 s"
        echo "$(date --iso-8601=seconds) earliest open moved to $LO_MIN by an F1 D16 window"
      fi
    fi
    now=$(date +%s); (( now >= LO_MIN - 660 )) && break
    w=$((LO_MIN - 660 - now)); (( w > 60 )) && w=60
    sleep $w
  done
  # Seal-gap gate (coordinator 8 Dec: keep the 600 s floor; abort before prepare when it cannot be met). The window
  # opens 660 s after prepare.sh fixes genesis (config.sh startTime = now + GENESIS_DELAY 900; window = genesis-240),
  # so everything after that moment must end within 660 - 600 = 60 s. Calibration K: the kit's own post-assembly
  # steps (dry preflight, real-package tests, runtime sha256 check + inventory verify) timed now on the last
  # assembly CAL (read-only, its window long past). Measured ratio of the whole post-genesis time to K: attempt 30
  # 19 s / 8 s = 2.4; c22n38 270 s / 133 s = 2.0. Assemble only when 2.4 * K <= 55 s (5 s margin); else re-measure
  # every 240 s, at most 15 times, then stop without assembling.
  for cal in $(seq 1 15); do
    t0=$(date +%s.%N)
    cdry=$S/cal/dry-$cal-$(date +%s%N).txt
    python3 -I -B $P/composed_dry_preflight.py $CAL $cdry > /dev/null 2>&1
    python3 -I -B $S/kitlib.py dry $cdry > /dev/null 2>&1 || { echo "NOT_ASSEMBLED: calibration dry preflight record on $CAL incomplete"; exit 6; }
    (cd $P && SP213_REAL_ASSEMBLY="$PWD/../../../../$(basename $CAL)" PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_role_restart.RealConfigTests test_op05_dry_preflight.StopBoundTests test_composed_dry_preflight.RealPackageTests test_composed_dry_preflight.ConsensusGroupTests > $S/cal/real-$cal.out 2>&1); echo $? > $S/cal/real-$cal.exit
    python3 -I -B $S/kitlib.py realtests $S/cal/real-$cal.exit $S/cal/real-$cal.out || { echo "NOT_ASSEMBLED: calibration real-package tests on $CAL failed ($S/cal/real-$cal.out)"; exit 6; }
    (cd $CAL && sha256sum --check --status ordinary-runtime.sha256) || { echo "NOT_ASSEMBLED: calibration runtime sha256 check on $CAL failed"; exit 6; }
    python3 -I -B $CAL/ordinary-runtime-inventory.py verify $CAL > /dev/null 2>&1 || { echo "NOT_ASSEMBLED: calibration inventory verify on $CAL failed"; exit 6; }
    K=$(python3 -c "import sys; print('%.1f' % (float(sys.argv[2]) - float(sys.argv[1])))" $t0 $(date +%s.%N))
    fits=$(python3 -c "import sys; print('yes' if 2.4 * float(sys.argv[1]) <= 55 else 'no')" $K)
    echo "$(date --iso-8601=seconds) calibration $cal on $(basename $CAL) (cpus $(taskset -pc $$ | sed "s/.*: //")): K=$K s, predicted post-genesis $(python3 -c "import sys; print('%.0f' % (2.4*float(sys.argv[1])))" $K) s, fits=$fits" | tee -a $S/calibration.log
    [[ $fits == yes ]] && break
    (( cal == 15 )) && { echo "NOT_ASSEMBLED: the seal gap cannot be met at this host load"; exit 6; }
    sleep 240
  done
  python3 -I -B $S/f1window.py "$PWD" $(( $(date +%s) + 660 )) $(( $(date +%s) + 885 )) $F1_MODE || { echo "F1 window collision or unreadable"; exit 3; }
  sed -e "s#build/c22n17#$A#" -e "s#DRWA_SP2_13_PROCEDURES=op05 #DRWA_SP2_13_PROCEDURES=composed #" $S/../c22n17/assemble.command > $S/assemble.command
  grep -q "DRWA_SP2_13_PROCEDURES=composed " $S/assemble.command && ! grep -q "OP05_PART" $S/assemble.command || { echo SELECTION_NOT_SET; exit 2; }
  echo "$(date --iso-8601=seconds) assemble $A composed"
  command=$(cat $S/assemble.command) && [[ -n "$command" ]] || { echo ASSEMBLE_COMMAND_UNREADABLE; exit 2; }
  bash -c "$command" > $S/assemble-c22n$n.log 2>&1; rc=$?; echo $rc > $S/assemble.exit
  if [[ $rc != 0 ]]; then printf '%s\t-\t-\tassemble_exit_%s\t-\t-\t-\n' c22n$n $rc >> "$EV/assemblies.tsv"; echo ASSEMBLE_FAILED; exit 4; fi
  # The real-package tests read only the assembled package, as the dry preflight does: both run at once (each
  # unchanged); the seal waits for both.
  (cd $P && SP213_REAL_ASSEMBLY="$PWD/../../../../c22n$n" PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_role_restart.RealConfigTests test_op05_dry_preflight.StopBoundTests test_composed_dry_preflight.RealPackageTests test_composed_dry_preflight.ConsensusGroupTests > $S/real-tests-c22n$n.full 2>&1; echo $? > $S/real-tests-c22n$n.exit) &
  realpid=$!
  python3 -I -B $P/composed_dry_preflight.py $A "$EV/dry-c22n$n.txt" > /dev/null 2>&1
  wait $realpid
  grep -E "ok$|skipped|FAIL|ERROR|^Ran|^OK" $S/real-tests-c22n$n.full > $S/real-tests-c22n$n.out
  row=$(python3 -I -B - "$EV/dry-c22n$n.txt" "$A/manifest.json" $LO_MIN $S/real-tests-c22n$n.exit $S/real-tests-c22n$n.full $S <<'PY'
import json, sys
sys.path.insert(0, sys.argv[6]); import kitlib
want = {**{p: 'PASS' for p in ('P01','P02','P03','P04','P05','P08','P09','P11','P12','P14','P15','P16')}, **{p: 'LIVE' for p in ('P06','P07','P10')}}
real = 'yes' if kitlib.real_tests_ok(open(sys.argv[4]).read(), open(sys.argv[5]).read()) else 'no'
try:
    assembly, sha, st, ev = kitlib.dry_status(open(sys.argv[1]).read())
except (OSError, ValueError) as error:   # an incomplete record is never a passing row
    print('\t'.join([sys.argv[1], '-', '-', 'no (dry preflight record incomplete: %s)' % error, '-', '-', real])); sys.exit(0)
probe = '-'
try: probe = json.dumps(json.loads(ev['P15'])['pairs'])   # display column only; the gate is st == want
except (KeyError, TypeError, ValueError): probe = 'unreadable'
lo = json.load(open(sys.argv[2]))['clock']['operator_window'][0]
print('\t'.join([assembly, sha, st.get('P15', '-'), 'yes' if st == want else 'no', probe,
                 'yes' if lo >= int(sys.argv[3]) else 'no (%d s early)' % (int(sys.argv[3]) - lo), real]))
PY
) || row="c22n$n	-	-	no (row unreadable)	-	-	-"
  printf '%s\tattempt-%s/dry-c22n%s.txt\n' "$row" $ATTEMPT $n >> "$EV/assemblies.tsv"
  echo "$row"
  if [[ "$(cut -f4 <<< "$row")" == yes && "$(cut -f6 <<< "$row")" == yes && "$(cut -f7 <<< "$row")" == yes ]]; then
    cp "$EV/dry-c22n$n.txt" "$EV/DRY_PREFLIGHT.txt"
    { cat $S/runner-tests.part1c &&
      echo "cd $P && SP213_REAL_ASSEMBLY=$A python3 -m unittest -v test_role_restart.RealConfigTests test_op05_dry_preflight.StopBoundTests test_composed_dry_preflight.RealPackageTests test_composed_dry_preflight.ConsensusGroupTests" &&
      cat $S/real-tests-c22n$n.out
    } > $S/runner-tests.tail || { echo RUNNER_TESTS_TAIL_UNREADABLE; exit 2; }
    sed -e "s#ASSEMBLY#c22n$n#g" -e "s#ATTEMPT#$ATTEMPT#g" $S/seal-composed.tmpl > $S/seal.py
    python3 -I -B $S/seal.py $S $COMMIT $LO_MIN "$BASIS" $F1_MODE > $S/seal.out 2>&1; rc=$?; echo "seal exit $rc"; tail -8 $S/seal.out
    exit $rc
  fi
done
echo NO_ASSEMBLY_PASSED; exit 5
