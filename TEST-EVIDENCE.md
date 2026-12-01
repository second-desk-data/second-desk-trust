# Test evidence

Everything below was run on 2026-11-30 against the code in this
folder. Environment: Python 3.12.3, MCP SDK 1.x (mcp>=1.2,<2) in a
throwaway virtual environment. The raw JSON from the live stdio
run is kept at tests/evidence-raw.json.

## Tool list, as the server reports it over stdio

capsule_inspect, capsule_verify, mcp_config_audit, package_audit,
site_security_check, trust_report

## Unit tests

`python -m unittest discover -s tests` — 16 tests, all passing
(73 seconds; most of that is the demo capsule's own bundled test
suite running inside the full verification test).

- mcp_config_audit on tests/fixtures/bad_config.json, a fixture
  with one planted problem of each kind across 5 server entries:
  all five kinds found (command_not_found, missing_path,
  plaintext_secret, shell_invocation, root_filesystem_access),
  and the fixture secret value appears nowhere in the output.
- package_audit on tests/fixtures/badpkg: executable run.sh
  listed, install script setup.py listed, network code found in
  net.py at lines 3, 7, and 12, secret shaped strings found in
  secret.py at line 7 (GitHub token shape) and line 8 (a password
  assignment, key name reported), and neither planted value
  appears anywhere in the output.
- capsule_verify, full mode, on the CapsuleKit demo capsule
  (examples/capsules/sealpath in the CapsuleKit build): verdict
  VERIFIED, digest ok, hashes 32 of 32 ok, checks imports,
  bundled-tests, and engine-smoke all pass. That matches the
  verdict recorded in CapsuleKit's own examples/demo-output.json
  exactly. The full run took about 75 seconds because the
  capsule's bundled tests really run.
- trust_report on the fixture folder and on the capsule folder:
  grouped concerns returned for the first, capsule verdict
  VERIFIED (static mode) for the second.

## One real call per tool, over stdio

- capsule_inspect on the demo capsule: identity
  seconddesk/sealpath, 32 files, 227,646 bytes (code 15, test 11,
  check 3, doc 2, config 1), no structure errors.
- capsule_verify, static mode, on the demo capsule: VERIFIED,
  digest ok, hashes 32 of 32 ok, the 3 proof checks reported as
  skipped, as static mode promises.
- mcp_config_audit on the fixture config: 5 servers checked, 3
  high and 3 medium findings. High: the missing command, the
  plain text GITHUB_TOKEN (key named, value never shown), and
  the argument that hands over the whole drive. Medium: the
  missing argument path and the shell entry, flagged twice
  (shell command and the -c argument).
- package_audit on the fixture folder: 1 executable, 1 install
  script, 3 network hits, 2 secret shaped strings, as detailed
  above.
- trust_report on the fixture folder: headline "Concerns found.
  Read the findings before use." with three concerns covering
  the secrets, the install script, and the network code.
- site_security_check on https://seconddesk.onrender.com (my own
  site): status 200. All six standard security headers present
  (Strict-Transport-Security, Content-Security-Policy,
  X-Content-Type-Options, X-Frame-Options, Referrer-Policy,
  Permissions-Policy), none missing. Server header: cloudflare.
  Exposure paths /.env, /.git/HEAD, /.git/config, and
  /wp-config.php.bak all answered 404. TLS 1.3, certificate for
  onrender.com issued by Google Trust Services, valid
  2026-11-19 to 2027-02-17, covering onrender.com and
  *.onrender.com. Five requests made in total.

## One honest note on the site check

The first two attempts to fetch my own site failed inside the
tool: a TLS handshake timeout, then an incomplete read, because
urllib mishandles this site's chunked response behind its proxy.
I switched the fetch to http.client, which reads it cleanly, and
the results above are from the rerun. The failed attempts are
part of the record because a tool that checks other people's
sites has to say when the problem was on its own side.
