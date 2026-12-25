# BlueField-2 bench runs

The bench is one Dell R640 (iDRAC9) with the BlueField-2 MBF2H332A card
(`.kiro/specs/bluefield2-control-card/`, Requirement 10). Every run needs
Clark's typed go.

## Run 1: hardware facts (task 13)

The card runs NVIDIA's stock BlueField OS. `run1.py` runs from a
workstation that can reach the iDRAC, the card's out-of-band port and
the host OS over SSH. It answers the design's open questions 1 to 4 and
writes `OUT/report.md`, with every command's raw output beside it.

Before the run:

- the card runs a stock BFB, with the MFT tools (`mlxconfig`,
  `mlxprivhost`, `flint`) and passwordless `sudo` for the SSH user;
- the host runs any Linux with `lspci` and passwordless `sudo`;
- SSH to both works with keys (the script runs `ssh -o BatchMode=yes`);
- the server is on, and nothing on it minds a reboot and a power cycle.

```bash
export IDRAC_PASSWORD=...           # never on the command line
bench/bf2/run1.py --idrac <idrac address> --idrac-user root \
    --idrac-pin sha256:<the iDRAC certificate's SHA-256> \
    --card ubuntu@<card OOB address> --host root@<host address> \
    --out ~/bf2-run1
```

The pin is the SHA-256 of the iDRAC's certificate in DER:

```bash
openssl s_client -connect <idrac>:443 </dev/null 2>/dev/null |
    openssl x509 -outform der | sha256sum
```

The steps run in this order, and each one that changes power or settings
asks first (`--yes` skips the questions; `--steps` picks some):

| Step | What it does | Answers |
|---|---|---|
| `facts` | reads the card, the host and the iDRAC | crypto extensions, BFB and virtio-net versions, BIOS attribute names, AC recovery delay range, host BARs, rshim |
| `warm` | Redfish `ForceRestart` of the host | does the card keep running? |
| `s5` | `GracefulShutdown` (then `ForceOff`), wait, `On` | is the card powered in S5? |
| `restriction` | `mlxprivhost r`, card reboot, server power cycle, then put back | does the restriction persist? |

Send the `OUT` directory back to the thread (or attach `report.md` and
`answers.json`). Reading the virtio-net controller's licence needs a
person, so the report points at its file instead of judging it.

## Runs 2 and 3 (tasks 14 and 15)

Run 2 installs our card image, so it waits for run 1's results (the
vendored NVIDIA files come from the BFB it identifies) and for a
production Secure Boot key. Run 3 needs a second card and a DAC cable.
