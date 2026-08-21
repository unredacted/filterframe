# Vendored GoBGP protobuf definitions

These are copied unmodified from GoBGP's `api/` directory. They are vendored
rather than fetched at build time so that a build is reproducible without
network access, and so that a change to the wire contract shows up as a diff in
a pull request rather than as a silent behaviour change on the next build.

`SOURCE.json` records a SHA-256 for each file. CI verifies the bundle against it,
so a proto edited by hand — or a partial re-vendor — fails the build rather than
shipping an encoder that silently disagrees with the daemon on the other end.

## Re-vendoring

    cp <gobgp>/api/*.proto crates/bgp/proto/
    ./ci/refresh-proto-manifest.sh

Then rebuild and run the GoBGP integration tests. A field number that moved is
not a compile error — it is a runtime disagreement — so those tests are the only
thing that catches it.
