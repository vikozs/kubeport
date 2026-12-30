# Changelog

## [Unreleased]

## [0.2.0] - 2026-12-30

**A green check of an earlier version may have missed files or objects. Run it again.**

### Fixed: checks that said too little
- A directory named `charts`, `..` or `.something` was not scanned when given on the
  command line.
- Files that could not be parsed, and an input without any Kubernetes object, gave exit
  code 0. Both are exit code 2 now (`--skip-invalid`, `--allow-empty`). A kustomization
  that does not build is an error instead of a scan of its raw files.
- The objects of an OpenShift Template are checked.
- PSA restricted: `runAsUser` without `runAsNonRoot: true`, an explicit seccomp
  `Unconfined`, and `privileged`, `hostPath` and host namespaces in a profile that only
  sets `psa_level`.
- OpenShift: a pinned `fsGroup` is an error, also when it is 0.
- An `ingressClassName` that no controller on the target serves, and on GKE one that its
  controller does not read.
- A NetworkPolicy counts for a default-deny target only when it admits ingress.
- An unknown id in `--rule` or `--disable` is an error, and an id that another rule
  reports (`api/deprecated`, `net/foreign-ingress-annotations`) can be selected.
- File names that start with `-` are read as paths after `--`; the pre-commit hook uses it.

### Fixed: checks that said too much
- On OpenShift a missing `drop: [ALL]` or `allowPrivilegeEscalation` is info:
  restricted-v2 sets both at admission.
- UID 0 is info where it is allowed. Requests are not missing when limits are set. A
  StorageClass or IngressClass in the input counts. `rwx_classes` of a profile wins.
- Helm charts are rendered with their CRDs, for the version and APIs of each target.

### Fixed: translate
- Ports are translated between Service and pods when a Route becomes an Ingress and back.
- Comments and documents that are not Kubernetes objects are kept, and `.json` stays JSON.
- `--output` keeps subdirectories, works without `--write`, and refuses to write two
  files to one place. Input from stdin or a chart does not change where files go.
- A Route limited to some client addresses keeps the limit on nginx and ALB, and is not
  converted elsewhere. An Ingress with an `Exact` path does not become a Route. An
  Ingress made from a Route without plain HTTP does not serve it on Traefik and GKE.
- `apiVersion` changes only when the fields fit the new version. Metrics of
  `autoscaling/v2beta1` are converted.
- Template labels, parameters in keys and JSON values are applied. Autoscalers follow a
  converted DeploymentConfig. Expanded and converted objects are fixed in the same run.
- ReadWriteMany claims move only to a class that provides it, and a mapping is used only
  when the class exists.
- Manual notes are shown when nothing was changed. Large files no longer exhaust memory.

### Security
- The diff hides values of Secrets and private keys of Routes, and parse errors no longer
  quote the file.
- Text from manifests cannot print control characters or GitHub Actions commands.
- Links out of the given directory are not followed. New files keep the permissions of
  their source; rendered input is written with mode 0600.
- The action takes its inputs as environment variables and checks the download against
  the release checksums. The verify command names the release workflow and tag.

### Changed
- `profile init` starts from the facts of the base target and does not replace a file
  without `--force`. A profile file without `profile:` is named after the file.
- SARIF points at files of the repository and is valid without findings; empty lists in
  JSON are `[]`. JSON has `objects` for each target.

## [0.1.0]

First release.
