# measure: ready for source folders (22 Dec)
## Scan one version
    cd / && /tmp/claude-0/s/845954175119/scratchpad/fix/measure/run.sh SRCDIR TAG > /tmp/claude-0/s/845954175119/scratchpad/fix/measure/TAG.log 2>&1      (mkdir not needed; about 56 min; restartable)
Result: TAG/summary.txt, result.json, visible/hidden/changed/diff.tsv. Later against another tag: python3 -I /tmp/claude-0/s/845954175119/scratchpad/fix/measure/compare.py TAG OLDTAG
## Checked
- base (patched integration copy): 226/226 rc=0; a 0/144 free (249 deciding breaks hidden, 48 other); canary 1/226 visible (go-admin mysql DSN, as before)
- base vs today: only firebase/php-jwt README.md differs. 13 repos' "hidden differently" were random stand-in keys/certs (unpatched twice = equal after new norm)
- Stirling is now first pass only, like today's projection (with n8n, monica, terraform-provider-aws)
- compare.py: 10 random deciding breaks match the files; positive test (zero-to-production, real lines put back) counts as free, one line left out: not free
## Open
- speed patch (not chance, deterministic): php-jwt README.md:287 real "$decoded1 = JWT::decode($jwt1, $keys);"
  unpatched 84031ce hides " = JWT::decode($jwt" (known-value-partial): "$decoded1__redacted_privatekey_..__1, $keys);"; patched leaves the line as real (288 too)
  Not investigated (likely internal/store Since / internal/detect/known.go). Matters for protection if a real piece were missed.
- in files whose line count changes, visible/hidden counts come from an alignment and can list unchanged neighbour lines (php-jwt: 6/3, real change 2 lines)
## 22 Dec, second step
- compare.py: state "standin" (only e-mail stand-ins differ, break cause email) counts as fixed; cause per break from verify/fixes.json
- partial run: canary.sh TAG && python3 -I compare.py TAG (canary.sh not yet run with a real scanner; not run for waveA: it scans)
- run.sh: stop with TERM/Ctrl-C (kills the scanners), same command goes on; lock per TAG; warns below 2 GB (tested with a stand-in scanner)
- waveA partial: a 37 free of 98 scanned (144 in all); c 630 lines in 5 repos (not yet examined); LibreChat rc=124
## 23 Dec, waveD (5b4b3e6)
- 226/226 rc=0; by line 77/144 free, with judged causes (waveD/judged.py) 97 free / 47 still; first 100: 31/13
- newly hidden vs unfixed 1,686 (vs waveC 868); 0 withheld, 11 renamed newly; canary 0/226; 2.5x slower was load (CPU 1.1x)
- waveC: kept and tsv deleted, out/result.json/rescan.log stay. Tools: report.py, causes.py, buckets.py, cardcheck.py
## 23 Dec, waveE (1a08b3b), last scan
- 226/226 rc=0; line 77/144, judged 97 free / 47 still; f100 31/13; same repos as waveD; canary 0/226 visible; withheld 0, renamed 11 (none new)
- vs unfixed: 1,438,060 lines readable again, 1,873 newly hidden. vs waveD: 225 newly hidden, 31 newly readable (waveE/vswaveD/groups.txt)
- speed: CPU on the 10 slowest, side by side: waveE/cpu.log (cpu.py TAG1 TAG2 REPO...)
- waveD/kept deleted. delta.py NEW OLD compares two tags by value (needs NEW/vsOLD/result.json)

## 23 Dec, waveF (f46c715), last scan before the weekly reset
- 226/226 rc=0; line 78/144; canary 0/226 visible; readable again 1,438,292, newly hidden 1,908
- vs waveE by text: 251 more readable (certificates, public keys, published keys, templates, Basic of test logins), 48 more hidden (values over several lines); read, no secret among them
- scan/co, scan/kept and waveE/kept deleted (disk): the next scan needs the clones (REPOS.md has the commits) and the projection of 84031ce again
