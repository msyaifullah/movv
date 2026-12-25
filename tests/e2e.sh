#!/bin/bash
# Two-device end-to-end test. A = "Ravi's MacBook", B = "Priya's laptop".
set -u
M=${MOVV_BIN:-$(dirname "$0")/../target/release/movv}
T=/tmp/movv-e2e; rm -rf $T; mkdir -p $T
export MOVV_PASSWORD='family-test-password-123'
A() { MOVV_HOME=$T/a $M "$@"; }
B() { MOVV_HOME=$T/b $M "$@"; }
step() { echo; echo "=== $1"; }

step "init both devices"
A init --name "Ravi's MacBook" | tail -2
B init --name "Priya's laptop" | tail -2
AID=$(A id); BID=$(B id)

step "pairing refused when B has not opened pairing"
(B serve > $T/b0.log 2>&1 &) ; sleep 4
echo 000000 | timeout 60 env MOVV_HOME=$T/a $M pair $BID 2>&1 | tail -1
pkill -INT -f "release/movv serve"; while pgrep -f "release/movv serve" >/dev/null; do sleep 0.2; done

step "B opens pairing; A tries a wrong code, then the right one"
(B serve --pairing > $T/b1.log 2>&1 &) ; sleep 4
mkfifo $T/codes
(timeout 120 env MOVV_HOME=$T/a $M pair $BID < $T/codes > $T/a_pair.log 2>&1 &)
exec 3>$T/codes
for i in $(seq 1 60); do grep -q "tell them this code" $T/b1.log && break; sleep 1; done
CODE=$(grep "tell them this code" $T/b1.log | grep -o '[0-9]\{3\} [0-9]\{3\}' | tr -d ' ')
WRONG=$(printf "%06d" $(( (10#$CODE + 1) % 1000000 )))
echo $WRONG >&3; sleep 3
echo $CODE >&3; sleep 4; exec 3>&-
cat $T/a_pair.log
grep -E "Paired|failed" $T/b1.log

step "A creates Family, shares with B as editor, adds a file, syncs"
head -c 3000000 /dev/urandom > $T/photo.jpg
A mkdir Family | head -1
A share Family "Priya's laptop" --role editor | head -1
A put Family $T/photo.jpg
A sync
pkill -INT -f "release/movv serve"; while pgrep -f "release/movv serve" >/dev/null; do sleep 0.2; done

step "B sees the shared directory and a temporary copy"
B dirs
B ls Family
B get Family photo.jpg $T/b_photo.jpg && cmp $T/photo.jpg $T/b_photo.jpg && echo "CONTENT IDENTICAL"

step "plaintext never on disk in B's vault"
python3 -c "
import os,sys
needle=open('$T/photo.jpg','rb').read()[1000:1032]
hits=[os.path.join(r,f) for r,_,fs in os.walk('$T/b') for f in fs if needle in open(os.path.join(r,f),'rb').read()]
print('LEAK in',hits) if hits else print('no plaintext found anywhere in the vault')
"

step "shared .env: A creates it, B edits it, A gets the edit"
(B serve > $T/b2.log 2>&1 &) ; sleep 4
printf 'DATABASE_URL=postgres://db\nAPI_KEY=abc123\n' | A write Family .env
A sync | tail -1
pkill -INT -f "release/movv serve"; while pgrep -f "release/movv serve" >/dev/null; do sleep 0.2; done
echo "B reads:"; B cat Family .env
printf 'DATABASE_URL=postgres://db\nAPI_KEY=rotated-456\n' | B write Family .env
(A serve > $T/a1.log 2>&1 &) ; sleep 4
B sync | tail -1
pkill -INT -f "release/movv serve"; while pgrep -f "release/movv serve" >/dev/null; do sleep 0.2; done
echo "A reads:"; A cat Family .env

step "receipts and notifications: B opened A's .env, so A is told"
A notifications | tee $T/a_notes.txt
grep -q "opened .env" $T/a_notes.txt && echo "RECEIPT RECEIVED" || echo "RECEIPT MISSING"
grep -q "saved version 2 of .env" $T/a_notes.txt && echo "CHANGE NOTIFIED" || echo "CHANGE NOTICE MISSING"
python3 -c "
import os
hits=[os.path.join(r,f) for d in ('$T/a','$T/b') for r,_,fs in os.walk(d) for f in fs if b'rotated-456' in open(os.path.join(r,f),'rb').read()]
print('LEAK in',hits) if hits else print('.env secret never stored unencrypted')
"

step "A deletes a shared file; B's copy is removed too"
(B serve > $T/b3.log 2>&1 &) ; sleep 4
A rm Family photo.jpg
A sync | tail -1
pkill -INT -f "release/movv serve"; while pgrep -f "release/movv serve" >/dev/null; do sleep 0.2; done
B ls Family | grep -q photo.jpg && echo "DELETE NOT SYNCED" || echo "DELETE SYNCED"

step "A removes trust in B; B (editor) tries to send a file to A"
A untrust "Priya's laptop"
(A serve > $T/a_serve.log 2>&1 &) ; sleep 4
echo "notes" > $T/notes.txt
B put Family $T/notes.txt
B sync
pkill -INT -f "release/movv serve"; while pgrep -f "release/movv serve" >/dev/null; do sleep 0.2; done

step "A audit history (verified)"
A audit
step "B audit history (verified)"
B audit --last 8

step "tamper with B's audit log (delete one line)"
sed -i '3d' $T/b/audit.log
B audit 2>&1 | tail -1
