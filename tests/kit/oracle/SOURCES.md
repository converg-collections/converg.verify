# Historical test sources

The source archives contain the exact files used by the recorded VRF and ACL
oracles. `sources.json` records their original commit IDs and SHA-256 hashes.
The tests check every recorded fixture against these bytes. They do not require
old Git objects or use the current source as a substitute for historical evidence.

The archives were copied from the original commits before history curation.
The recorded oracle outcomes are unchanged. One file differs from its original
commit: in `tests/unit/fixtures/cluster/intake-02-other-methods.json` a controller
home directory in two `_ansible_tmpdir` values now reads `/home/user`. The tests
do not read that value. `sources.json` and the oracle shards record the hash of
the file as archived. Archive members
are regular files with deterministic metadata. Tests read them without extracting
them to the filesystem.

`../history.json` maps the reference comparison's original baseline to its new
commit ID. The comparison tool checks that the Git tree is unchanged before
creating a historical checkout. Use a full clone for the `--explain` command.
