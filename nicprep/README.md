# nicprep

This project prepares camera frames for a vision model while their packets arrive, keeping only two rows of each frame in memory and using precomputed tables in place of arithmetic, the way a SmartNIC would. It is a small version of GLENFINNAN (SmartNIC-accelerated data processing for efficient vision AI pipelines).

## The testbed

`testbed.sh up` builds two network namespaces joined by a veth pair.

```
camera (netns cam) 10.4.0.1 eth0 <----veth----> eth0 10.4.0.2 server (netns srv)
```

The camera (`nicprep/camera.py`) sends 320 × 240 RGB frames at 30 frames per second over UDP, cut into 165 packets of at most 1,400 bytes of frame each. The model input is 224 × 224, three planes of normalised float32 values.

## How it works

1. `frames.py` computes, once, which two input columns and rows each output pixel mixes and with what whole-number weight (out of 256), and a look-up table that maps every byte value of every colour to its normalised float. This is the memoised arithmetic.
2. The full-frame receiver copies packets into a 230,400-byte buffer and preprocesses the frame when it is complete.
3. The streaming receiver keeps a buffer per input row, appends each packet's bytes to the right row (continuing rows and pixels split across packets), produces each output row as soon as its two input rows are complete, and deletes input rows no longer needed. This is localised windowing with boundary-aware state.
4. Every tenth frame, the receiver redraws the frame the camera sent and checks that its output is identical to the full-frame result.

## Results

From one run of `sudo python3 -m nicprep.run` on a 4-core Linux 6.18 machine, 8 seconds per setting.

| Mode | Streams | Frames finished of sent | Packets dropped by the kernel | CPU per frame | Wait after last packet | Most bytes held |
|---|---|---|---|---|---|---|
| full | 1 | 240 of 240 | 0 | 9.97 ms | 7.91 ms | 230,400 |
| full | 3 | 707 of 720 | 1,180 | 9.09 ms | 6.77 ms | 460,800 |
| full | 6 | 796 of 1,440 | 89,925 | 9.96 ms | 7.78 ms | 1,152,000 |
| stream | 1 | 240 of 240 | 0 | 10.17 ms | 0.49 ms | 1,880 |
| stream | 3 | 569 of 720 | 10,661 | 13.42 ms | 0.52 ms | 5,360 |
| stream | 6 | 624 of 1,440 | 111,242 | 12.79 ms | 0.49 ms | 10,000 |

`results/summary.md` also has 2 and 4 streams. Every comparison with the full-frame result passed. Streaming cut the memory per frame from 230,400 bytes to under 2,000 and the wait after the last packet from about 8 ms to 0.5 ms. It did not cut the CPU time, because here both versions run on the same CPU. In both modes the receiver ran out of CPU at 3 streams, its socket buffer filled and the kernel dropped packets, which is the bottleneck that moving the work onto a network card removes.

## Limitations

1. Everything runs in Python on the CPU, so the CPU saving that GLENFINNAN measures cannot be shown, only the memory and the delay.
2. Frames are raw pixels. Real cameras send compressed video (for example H.264), which has to be decoded before resizing, and the paper's pipelines include that step.
3. The streaming receiver gives up on a frame at the first lost or reordered packet. A card would need a policy for that too.

## Running it

It needs Linux with root (on Windows, an Ubuntu distribution in WSL2), iproute2, tcpdump and Python 3 with numpy. On Ubuntu, `sudo apt install iproute2 tcpdump`. Copy the folder into the Linux file system (for example `~/nicprep`) first, because files under `/mnt/c` lose their execute permission.

```
sudo ./testbed.sh up
sudo python3 -m nicprep.run --out results       # about 2 minutes
sudo ./testbed.sh down
```
