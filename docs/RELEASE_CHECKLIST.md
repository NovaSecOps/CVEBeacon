# Release checklist

This page covers the one-time repository setup, the per-release procedure, and
the checks that must pass before a release is published.

The workflow itself enforces three things: publishing jobs run only for a `v*`
tag push, both reference the `release` environment, and both require the
`RELEASE_PUBLISH_ENABLED` value in the merged `vars` context to be exactly
`true` before checkout, registry login, image push or release creation. GitHub
creates a referenced environment automatically when it does not exist, without
reviewers or rules, so the environment name alone is not protection. The
workflow cannot prove that the variable is environment-scoped, that reviewers
are required, or that the tag rule and admin-bypass settings exist; GitHub
enforces those only when the environment is configured. The setup and
verification below are release prerequisites.

| Control | Enforced by |
| --- | --- |
| Publish on `v*` tag push only | Workflow conditions |
| `RELEASE_PUBLISH_ENABLED` is exactly `true` in merged `vars` | Workflow step (cannot distinguish scope) |
| Variable scoped to the `release` environment | Repository configuration; verified manually |
| Required reviewers | GitHub environment protection |
| Tag rule `v*` | GitHub environment protection |
| Administrative bypass disabled | GitHub environment protection |

The opt-in makes a missing environment fail closed only while the variable is
absent. A repository- or organization-level variable would pass the workflow
step, which is why step 5 below forbids that scope and step 9 verifies the
environment directly.

## One-time setup

1. In the repository settings, open **Environments** and create `release`.
2. Add at least one required reviewer. Enable **Prevent self-review** only
   when a second reviewer exists; with a single possible reviewer it blocks
   every release deployment.
3. Add a deployment **Tag** rule for `v*`. Use a tag rule, not a branch rule.
4. Turn off **Allow administrators to bypass configured protection rules**.
5. Only after steps 1-4, add an environment variable
   `RELEASE_PUBLISH_ENABLED` with the value `true` to `release`. Do not create
   this variable at repository or organization level. The workflow reads the
   merged value and cannot verify its scope; a repository-level variable would
   defeat the missing-environment protection. The verification below reads the
   environment directly.
6. Keep the default `GITHUB_TOKEN` permissions read-only at repository level.
   The workflow requests `contents: write` only in the release job and
   `packages: write` only in the container publish job.
7. Confirm that the repository packages namespace can host
   `ghcr.io/novasecops/cvebeacon`. Make the package public after the first
   publish, or grant the intended audience read access.
8. Add the `RELEASE_SIGNING_KEY` secret to the protected `release` environment
   using the key setup below. No personal token or registry password is needed.
9. Verify the setup read-only after the variable is in place:

   ```console
   gh api repos/NovaSecOps/CVEBeacon/environments/release \
     --jq '{can_admins_bypass, protection_rules, deployment_branch_policy}'
   gh api repos/NovaSecOps/CVEBeacon/environments/release/deployment-branch-policies \
     --jq '.branch_policies[] | {name, type}'
   gh api repos/NovaSecOps/CVEBeacon/environments/release/variables \
     --jq '.variables[] | {name, value}'
   gh api repos/NovaSecOps/CVEBeacon/environments/release/secrets \
     --jq '.secrets[].name'
   ```

   Confirm `can_admins_bypass` is `false`, `protection_rules` contains a
   `required_reviewers` rule, the branch policies list a `tag` named `v*`, the
   environment variables include `RELEASE_PUBLISH_ENABLED=true`, and the
   environment secrets include `RELEASE_SIGNING_KEY`. The variable and secret
   checks read the environment directly; repository-level values with the same
   names are not sufficient and must be removed.
10. Add a repository tag ruleset that blocks updates and deletions for `v*`.
    The release job also verifies that the tag still points at the built
    commit before creating the draft, but the ruleset prevents the move in the
    first place. The ruleset list endpoint does not return conditions or
    rules; verify the detail endpoint for each tag ruleset:

    ```console
    gh api repos/NovaSecOps/CVEBeacon/rulesets \
      --jq '.[] | select(.target == "tag") | .id'
    gh api repos/NovaSecOps/CVEBeacon/rulesets/<id> \
      --jq '{target, enforcement, conditions, rules, bypass_actors}'
    ```

    Confirm the detail response targets `tag`, includes `refs/tags/v*` in
    `conditions.ref_name.include`, lists `deletion` and `update` rules, has
    `enforcement` set to `active`, and has no bypass actors.

## Before tagging

- Confirm distributions include the Apache-2.0 `LICENSE` and project attribution `NOTICE`.
- Run the deterministic test suite on every supported Python version.
- Build and smoke-test the standalone executable separately on Windows and Linux.
- Review dependency versions and vulnerability advisories.
- Confirm the source and network documentation against current endpoints.
- Scan the public tree for secrets, private inventories, machine-specific paths, and generated state.
- Confirm `version` in `pyproject.toml`; bump it only for a new release. The
  tag must equal `v` plus that exact version (`0.1.0` becomes `v0.1.0`).
- Update the release notes template values that are not filled in by the
  workflow, and commit the version change, if any.
- Keep review and publishing checklist items in the release job summary; the
  release notes template is the public release body.
- Treat changes to `requirements/release-build.txt` as reviewed changes. The
  python distribution build fails when a pinned version or hash does not match
  the index.
- Open a pull request that touches `.github/workflows/release.yml` or a
  packaging file when the workflow itself changed, and confirm the build-only
  jobs pass.

## Release procedure

1. Merge the version bump to `main` and confirm the validation workflows pass.
2. Create and push the annotated tag from the release commit. Pushing the tag
   starts the release workflow; it does not publish anything by itself.
3. Approve the `release` environment deployment requests for all three gated
   jobs: `release-signing` (signing the release artifacts), `container-publish`
   (publishing the image), and `release` (creating the draft release). Approval
   is required before signing, an image push or draft creation. Container
   publishing is serialized across all release tags: one shared concurrency
   group with cancellation disabled covers the registry check through the
   image push. Queued publish runs
   execute one at a time, and a newer queued run can replace an older waiting
   run, so publish tags one at a time.
4. Wait for the `verify`, `python-dist`, `windows-exe`, `container-publish` and
   `release` jobs. If a job fails, do not assume the run left nothing behind:
   the image push happens before draft creation, and a draft can exist with
   only some of its assets. Inspect the registry tags and any existing draft
   before retrying or cleaning up; see [Recovery from a partial run](#recovery-from-a-partial-run).
   The release job also verifies that the tag still resolves to the commit the
   run built; a moved or recreated tag stops draft creation.
5. Review the release job summary checklist. Open the draft release and review
   the generated notes, the asset list, and `SHA256SUMS`.
6. Download the assets and verify the checksums with
   `sha256sum -c SHA256SUMS`. Install the wheel in a clean environment and run
   `cvebeacon --help`. Extract the Windows archive on a Windows host and run
   `.\cvebeacon.exe --help`.
7. Confirm the published image tag and the manifest digest recorded in the
   notes (replace `0.1.0` with the released version). The version tag is
   immutable. For a stable release, also confirm `latest`:

   ```console
   docker buildx imagetools inspect ghcr.io/novasecops/cvebeacon:0.1.0
   docker pull ghcr.io/novasecops/cvebeacon:0.1.0
   docker run --rm --network none --read-only --cap-drop ALL \
     --security-opt no-new-privileges:true \
     ghcr.io/novasecops/cvebeacon:0.1.0 --help
   docker buildx imagetools inspect ghcr.io/novasecops/cvebeacon:latest
   ```

   `latest` moves only when the version is the highest stable tag in the
   registry at the time the serialized publish job runs. A pre-release
   publishes only its version tag and does not create or move `latest`.

8. Publish the draft release only after the checks above pass. Publishing is a
   separate manual action; the workflow never publishes a release.
9. Check release availability as three separate results:

   - **Transport:** check the `curl` exit status. A connection failure or
     timeout means the request did not complete.
   - **HTTP status:** make one bounded request to the release page:

     ```console
     curl --max-time 20 -sS -o /dev/null -w '%{http_code}\n' \
       https://github.com/NovaSecOps/CVEBeacon/releases/tag/vVERSION
     ```

     Record both the printed code and the command's exit status. `000` means
     there was no HTTP response; it does not mean the release is unpublished.
   - **Publication state:** check the release record separately and confirm it
     is published, not a draft. An HTTP response alone does not establish that
     state.

   Confirm the published release page lists every asset and the source
   archives.
10. Announce the release only after the GHCR package visibility and the
    release assets are confirmed.

## Recovery from a partial run

GitHub release creation and its asset uploads are separate operations, and the
image push happens before either. A failed or interrupted run can therefore
leave a published image, a draft with only some assets, or both. The workflow
does not roll either back. Inspect first; keep cleanup manual and
owner-authorized.

1. List the failed run's jobs and its downloadable artifacts. Confirm which
   jobs completed.
2. Inspect the image tags and digest:

   ```console
   docker buildx imagetools inspect ghcr.io/novasecops/cvebeacon:VERSION
   docker buildx imagetools inspect ghcr.io/novasecops/cvebeacon:latest
   ```

3. Inspect any existing draft and its assets:

   ```console
   gh release view vVERSION --json isDraft,assets
   ```

4. If the version image already exists, do not re-run the publish job. It
   refuses to overwrite an existing version tag. Reuse the digest recorded by
   the original run when completing or repairing the release.
5. If a draft contains only some assets, download and compare them against
   `SHA256SUMS` before deleting or completing it. Delete or replace draft
   assets only with owner approval, and never publish an incomplete draft.
6. If the version image is wrong and its release is still unpublished, publish
   a superseding patch version. Deleting an unpublished GHCR package version is
   an owner decision; never move or retag an existing version.
7. If `latest` was not moved, leave it. The workflow promotes `latest` only
   when the released version is the highest stable tag present when the
   serialized publish job runs. Publish the next higher patch and let the
   workflow move `latest` forward; do not point it backward by hand.

## After publishing

- Keep the tag and the release immutable. Fix a defect with a new patch
  version; do not move or re-create the tag.
- Record the image digest and the checksums from the release in the
  operational notes for the deployments that consume them.
- Roll back a deployment with the matching image tag and a database backup,
  not with an in-place database downgrade.
- If an artifact is wrong, edit the draft before publishing when possible.
  After publishing, mark the release as withdrawn in its notes and publish a
  corrected patch release rather than replacing assets.

## One-time release signature setup

Generate a dedicated Ed25519 signing key on a trusted administrative machine:

```console
ssh-keygen -t ed25519 -N '' -f release-signing-key -C cvebeacon-release
ssh-keygen -lf release-signing-key.pub
```

On Windows, run the `ssh-keygen` command from `cmd.exe` with `-N ""`, or from a
POSIX shell. Windows PowerShell drops the empty argument and fails with "Too
many arguments". Do not use PowerShell quoting workarounds: newer PowerShell
versions can pass the quote characters through literally and silently set a
passphrase made of quotes.

Keep a secure offline copy of the private key. Put its complete private-key text
in the **environment** secret `RELEASE_SIGNING_KEY` on the existing protected
`release` environment. Do not create a repository-wide secret or commit the
private key. A protected `release-signing` gate signs and verifies the complete artifact set
before either container publication or drafting the release can run. Only that
job receives the signing secret; the container job never receives the key. The signing step writes it to a private temporary file
and removes that file on exit.

The public key is pinned in `src/cvebeacon/release-allowed-signers` as
`cvebeacon-release namespaces="cvebeacon-release"` followed by the public key
type and base64 public key. Confirm that pin matches the fingerprint distributed
independently. For a fork, pin the fork owner's key and configure its repository
in both update settings and administrator policy. Rotate keys through an
authenticated administrator update to the allowed-signers file; never trust a
new key from an unsigned asset.

The release builds core, extensions and automation wheels and a binary runtime
wheelhouse for the documented native targets. All artifacts, including dependency
wheels, are hashed in `SHA256SUMS`. The workflow signs that exact manifest with
`ssh-keygen -Y sign -n cvebeacon-release`, then verifies it against the packaged
pin before either publication job is eligible. The draft job verifies the
signature and all checksums again after downloading the signed artifact set. Refuse publication if the pin or signature fails.
An updater checks the signature before trusting hashes, verifies every artifact,
and installs only from the verified wheel directory. A checksum file without
its SSH signature is insufficient.

Before publishing the draft, verify all three package versions match the tag,
verify `SHA256SUMS.sig` and `sha256sum --check SHA256SUMS`, and run the scratch
upgrade acceptance described in [upgrading](UPGRADING.md). Never replace assets
on an already published release.
