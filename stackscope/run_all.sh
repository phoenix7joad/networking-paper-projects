#!/usr/bin/env bash
# Rebuilds every result in results/. Needs root, and takes about six minutes.
set -euo pipefail
make
./testbed.sh down >/dev/null; ./testbed.sh up
rm -rf results
python3 -m stackscope.run --name baseline --seconds 20
python3 -m stackscope.analyse baseline results/baseline
for f in cli-vnic-loss host-loss srv-vnic-loss srv-app-wait srv-app-cpu srv-cpu; do
    python3 -m stackscope.run --name fault-$f --fault $f --seconds 30
    python3 -m stackscope.analyse localise results/fault-$f > /dev/null
done
python3 -m stackscope.analyse summary results | tee results/summary.md
for i in 1 2; do
    python3 -m stackscope.run --name overhead-bpf-$i --rate 0 --seconds 15
    python3 -m stackscope.run --name overhead-nobpf-$i --rate 0 --seconds 15 --no-bpf
    python3 -m stackscope.analyse overhead results/overhead-bpf-$i results/overhead-nobpf-$i | tee results/overhead-$i.txt
done
