#!/bin/bash
# Three devices: Ravi (owner), Priya (editor) and Nani (viewer).
# Priya and Nani never pair with each other; Ravi relays. Then an interrupted big transfer resumes.
set -u
M=${MOVV_BIN:-$(dirname "$0")/../target/release/movv}
T=/tmp/movv-relay; rm -rf $T; mkdir -p $T
export MOVV_PASSWORD='relay-test-password-1'
R() { MOVV_HOME=$T/r $M "$@"; }
P() { MOVV_HOME=$T/p $M "$@"; }
N() { MOVV_HOME=$T/n $M "$@"; }
step() { echo; echo "=== $1"; }
stop() { pkill -INT -f "release/movv serve" 2>/dev/null; while pgrep -f "release/movv serve" >/dev/null; do sleep 0.2; done; }
pair_with_ravi() { # $1 = function name of the requester
  (R serve --pairing > $T/r-pair.log 2>&1 &); sleep 4
  rm -f $T/fifo; mkfifo $T/fifo
  ( $1 pair $RID < $T/fifo > $T/pair.log 2>&1 & ); exec 3>$T/fifo
  for i in $(seq 1 60); do grep -q "tell them this code" $T/r-pair.log && break; sleep 1; done
  grep -o '[0-9]\{3\} [0-9]\{3\}' $T/r-pair.log | tr -d ' ' >&3; sleep 5; exec 3>&-
  tail -1 $T/pair.log; stop
}

step "set up three devices; Priya and Nani each pair with Ravi only"
R init --name "Ravi" >/dev/null; P init --name "Priya" >/dev/null; N init --name "Nani" >/dev/null
RID=$(R id)
pair_with_ravi P
pair_with_ravi N

step "Ravi shares Family: Priya can edit, Nani can view"
R mkdir Family >/dev/null
R share Family Priya --role editor >/dev/null
R share Family Nani --role viewer >/dev/null
(P serve > $T/p.log 2>&1 &); (N serve > $T/n.log 2>&1 &); sleep 4
R sync | tail -1; stop

step "Priya adds a folder of photos; it reaches Ravi"
mkdir -p "$T/Trip 2026/Day 1"; head -c 200000 /dev/urandom > "$T/Trip 2026/Day 1/beach.jpg"; echo "# plan" > "$T/Trip 2026/plan.md"
P put Family "$T/Trip 2026" --to Photos
(R serve > $T/r.log 2>&1 &); sleep 4
P sync | tail -1; stop

step "Ravi relays to Nani, who has never paired with Priya"
(N serve > $T/n.log 2>&1 &); sleep 4
R sync | tail -1; stop
echo "Nani's view of Family/Photos/Trip 2026:"; N ls Family "Photos/Trip 2026"
N get Family "Photos/Trip 2026/Day 1/beach.jpg" $T/nani-beach.jpg >/dev/null && cmp "$T/Trip 2026/Day 1/beach.jpg" $T/nani-beach.jpg && echo "RELAYED CONTENT IDENTICAL"
N audit --last 3 | grep -E "received|Verified"

step "Nani (viewer) tries to add a file: refused locally"
echo hi > $T/x.txt; N put Family $T/x.txt 2>&1 | tail -1

step "Nani saved a copy of Priya's photo: the receipt reaches Priya through Ravi"
(R serve > $T/r.log 2>&1 &); sleep 4
N sync | tail -1; stop
(P serve > $T/p.log 2>&1 &); sleep 4
R sync | tail -1; stop
P notifications | grep -E "saved a decrypted copy of beach.jpg" && echo "RECEIPT RELAYED" || echo "RECEIPT NOT RELAYED"

step "big transfer interrupted, then resumed"
head -c 400000000 /dev/urandom > $T/video.mov
P put Family $T/video.mov --to Videos >/dev/null
(R serve > $T/r.log 2>&1 &); sleep 4
(P sync > $T/p-sync1.log 2>&1 &)
for i in $(seq 1 200); do  # cut the connection once ~50 MB have arrived
  n=$(du -b $T/r/blobs/*.recv 2>/dev/null | awk '{s+=$1} END {print s+0}'); [ "$n" -gt 50000000 ] && break; sleep 0.05
done
pkill -9 -f "movv sync"; sleep 2
echo "interrupted; partial bytes on Ravi's side: $(du -b $T/r/blobs/*.recv 2>/dev/null | awk '{s+=$1} END {print s+0}')"
for try in 1 2 3 4 5 6; do   # the receiver may still be closing the dropped connection
  out=$(P sync 2>&1); echo "$out" | grep -q "Sent 1" && break; echo "retry $try: $(echo "$out" | grep -o 'still receiving[^)]*' | head -1)"; sleep 10
done; echo "$out" | tail -1; stop
R audit --last 2 | grep -E "video|Verified"
R get Family Videos/video.mov $T/ravi-video.mov >/dev/null && cmp $T/video.mov $T/ravi-video.mov && echo "RESUMED CONTENT IDENTICAL"
python3 -c "
import os
needle=open('$T/Trip 2026/Day 1/beach.jpg','rb').read()[5000:5032]
hits=[os.path.join(r,f) for d in ('$T/r','$T/p','$T/n') for r,_,fs in os.walk(d) for f in fs if needle in open(os.path.join(r,f),'rb').read()]
print('LEAK in',hits) if hits else print('no plaintext in any of the three vaults')
"
