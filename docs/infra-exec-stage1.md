# Infrastructure exec migration

The gateway can evaluate ssh, kubectl, virtctl and glab through its own
policy handler. Existing CLI wrappers are unchanged in this stage.
The feature is off unless `INFRA_EXEC_ENABLED=1`.

## Deployment prerequisites

1. Mount a reviewed execution profile file and set
   `INFRA_EXEC_PROFILES_FILE` to its path. See
   `infra-exec-profiles.example.yaml`. Profiles reference gateway environment
   variables and contain no credential values.
2. Make the configured binaries, SSH identity and known_hosts, Kubernetes
   configuration, and GitLab token available to the gateway. Configure
   `INFRA_GITLAB_HOST` for the intended GitLab instance. The example uses
   glab 1.139.0 installed by the image build.
3. Keep the existing policy directory mounted. The gateway reads
   `ssh.yaml`, `k8s.yaml` and the adjacent `glab-wrapper.yaml` on each call.
   SSH safe patterns and virtctl rules live in `gateway/infra_policy.yaml`.
4. Configure the token-gated skills compound to expose exec. Skill calls
   must call exec_run through that compound for the existing bypass to apply.
5. Test in staging before enabling the flag on either deployment.

Use the same image tag and profile schema in both deployment Makefiles.
Record the image digest and previous configuration for rollback.

## Verification

Compare policy decisions with the current wrappers for safe and sensitive
SSH commands, test and production Kubernetes contexts, VM operations, and
GitLab reads and writes. Test missing contexts, connection overrides,
GitLab API fields and credentials, session grant expiration, confirm-hard,
and skill approvals. Check that approvals and logs contain no secrets.
Run read-only commands against approved targets using native MCP.

SSH uses noninteractive OpenSSH with strict host-key checking. Sudo uses
`sudo -n` and requires an existing noninteractive authorization on the
remote host. Password-based sudo and interactive virtctl consoles need
separate verification before cutover. Legacy exec calls using caller-supplied
SSH helper environment fields are rejected when enabled; migrate those
callers before enabling the flag.

## Rollback

Disable `INFRA_EXEC_ENABLED` and restore the previous image and deployment
configuration if staging checks fail. Keep wrappers and their credentials
unchanged until native MCP verification passes.
