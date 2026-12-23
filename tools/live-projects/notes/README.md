Working notes of the trial of redact-proxy on 226 projects. They are for the next round and belong to no release.

- `REPOS.md`, `pins.txt`: the 226 projects, and the commit of each that was read.
- `tests-run4.md`: the 24 projects that open behind the proxy and whose own tests fail there, with the causes as far as known.
- `fetch.sh`, `sum2.py`: fetch the logs of a run of `bench.yml` and make the table of it.
- `scan/`: the scan without running anything: what each project looks like in the sandbox, against `live-projects`. `STATE.md` says how; the paths in the scripts are those of the machine they ran on.
