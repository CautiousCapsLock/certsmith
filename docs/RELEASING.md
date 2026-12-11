# Releasing

How a change reaches a release. Written for the maintainer and for anyone running the pipeline on the
maintainer's behalf.

## Branches

`main` is the only long-lived branch: everything on it has passed CI, and releases are tagged on it. Work is done on
short-lived branches (`claude/<topic>` for work done with Claude) and reaches `main` by a pull request. The repository
deletes a branch once its pull request is merged. Dependabot pull requests target `main` like any other.

## A change

1. Branch from `main`. Keep each commit to one concern, with the tests and documentation it needs.
2. Before pushing: `gofmt -l .`, `go vet ./...`, `go test -race ./...`, `sh scripts/check-docs.sh`,
   `sh scripts/check-private-addrs.sh`, `go run ./scripts/notices -check`, `sh scripts/test-install.sh` and
   `sh scripts/test-get.sh` (the CI job runs the same).
3. Push the branch and open a pull request into `main`. Wait for the checks to be green, then merge it.
4. To try it on your own equipment first, tag a test build on the branch (see Test builds) before merging.

## A release

1. Choose the version `X.Y.Z` (semantic versioning: fixes and interface changes are a patch or minor release,
   anything that changes stored data or an installer option deserves a minor release).
2. Write the release notes as `internal/web/static/releases/vX.Y.Z.md`, in plain bullet points under headings
   (New, Improved, Fixed, Security). The program shows this file as "this version", and the release workflow
   publishes it as the GitHub release description. A stable tag without it is refused, in the first seconds of
   the run.
3. Merge it into `main` through a pull request, as any change.
4. Tag that commit on `main`:

```sh
git checkout main && git pull
git tag -a vX.Y.Z -m "CertSmith X.Y.Z: <one line>"
git push origin vX.Y.Z
```

5. The `release` workflow runs the tests, builds the amd64 and arm64 archives, attests them and publishes the
   release. Watch it finish.
6. Verify as an anonymous visitor: the release is not a draft, it has both archives and `SHA256SUMS`, the
   checksums match, and the attestation exists for the archive digest
   (`gh attestation verify <archive> --repo CautiousCapsLock/certsmith`).
7. Update an installation with Update now (or the quick-install command from the README) and check the version and
   Settings → Software → Release notes.

## Signing

`SHA256SUMS.sig` is made by the release workflow with the repository secret `RELEASE_SIGNING_KEY`, whose public half is
`internal/update/release.pub`. An installation only updates itself to a release signed with the key it was built with.
To make a key (once, or to replace a lost one):

```sh
go run ./scripts/sign -generate | gh secret set RELEASE_SIGNING_KEY --repo CautiousCapsLock/certsmith
git add internal/update/release.pub && git commit -m "Release signing key"
```

The private key is not kept anywhere else. Replacing it means installations built with the old one must be updated by
command once.

## Test builds

A tag with a suffix is published as a pre-release, may go without a notes file (its notes are generated from the
commits), and can be put on any commit, a pull request's branch included:

```sh
git tag -a vX.Y.Z-beta.N -m "CertSmith X.Y.Z beta N" && git push origin vX.Y.Z-beta.N
```

An installation offers it under Update now only when Settings → Software → Offer test builds is on; otherwise install it by
command with `CERTSMITH_VERSION=vX.Y.Z-beta.N`. Test builds of a version are numbered `-beta.1`, `-beta.2` and so on,
and sort before the release itself. (0.15.0 used `-rc1` to `-rcN`, from before this scheme; `rc` sorts after `beta`,
so 0.15.0 keeps `rc` to its end.)

## Mistakes

Release tags cannot be deleted or moved: the `release-tags` ruleset protects every `v*` tag. A tag that went wrong
stays where it is, and the fix is released under the next patch version.

- **Tagged without the notes file:** the workflow stops before building, so nothing is published. Write the notes
  for the next patch version, merge them, and tag that version.
- **A release was created by hand on GitHub:** the workflow creates the release itself, so a hand-made one has no
  archives and, as Latest, breaks the quick install and Update now. Delete it at once
  (`gh release delete vX.Y.Z --yes`; the tag stays), then release the next patch version as above.
- **A bad release is already published:** delete the GitHub release, fix, and publish the next patch version.
  Do not reuse a version number: installations compare versions, and archives may already be cached.
