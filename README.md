# openstack-janitor

[![CI](https://github.com/mabunemeh/openstack-janitor/actions/workflows/ci.yml/badge.svg)](https://github.com/mabunemeh/openstack-janitor/actions/workflows/ci.yml)

`janitor` finds orphaned and wasteful resources in an OpenStack cloud:
unattached volumes, old snapshots, unused images, idle floating IPs and
similar. It can report them or delete them. It is for operators and project
owners who want to find out what is costing quota or money and clean it up.

`janitor audit` only reads. `janitor clean` deletes, and deletes can't be
undone.

## Install

Requires Python 3.10 or later.

```sh
pipx install openstack-janitor   # recommended for CLI use
# or
pip install openstack-janitor
```

There is also a standalone Linux binary that needs no Python. It is built
against glibc 2.28, so it runs on RHEL 8-era hosts whose system Python is too
old for the package:

```sh
curl -LO https://github.com/mabunemeh/openstack-janitor/releases/latest/download/janitor-linux-x86_64
chmod +x janitor-linux-x86_64
./janitor-linux-x86_64 audit --cloud my-cloud
```

From source:

```sh
git clone https://github.com/mabunemeh/openstack-janitor
cd openstack-janitor
pip install -e .
```

Source installs with an old distro pip (for example pip 22.0 on Ubuntu 22.04)
can fail with `No module named 'packaging.licenses'`, because the patched pip
leaks the system's old `packaging` into the build. Use a fresh venv with an
upgraded pip: `python3 -m venv .venv && .venv/bin/pip install -U pip`.
Installing from PyPI is not affected.

## Authentication

`janitor` connects through
[openstacksdk](https://docs.openstack.org/openstacksdk/latest/), so it accepts
the same credentials as the `openstack` CLI:

- a named cloud from `clouds.yaml`, with `--cloud my-cloud` or `OS_CLOUD`
- the standard `OS_*` variables (`OS_AUTH_URL`, `OS_USERNAME`, `OS_PASSWORD`,
  `OS_PROJECT_NAME` and so on) when no cloud is named

The openstacksdk
[configuration docs](https://docs.openstack.org/openstacksdk/latest/user/config/configuration.html)
give the full lookup order.

## Auditing

```sh
janitor detectors                                    # list detector names; no cloud needed
janitor audit                                        # run every detector
janitor audit -c my-cloud
janitor audit -d unattached-volumes -d orphaned-ports
janitor audit -f json > findings.json
janitor audit -f html > report.html
janitor audit --long
```

| Option | Meaning |
| --- | --- |
| `-c`, `--cloud` | Named cloud from `clouds.yaml`. |
| `-d`, `--detector` | Run only this detector. Repeatable. Default: all enabled detectors. |
| `-f`, `--format` | `table` (default), `json` or `html`. JSON and HTML go to stdout. |
| `-l`, `--long` | Show all extra columns in the table. |
| `-C`, `--config` | Path to `janitor.toml`. See [Configuration](#configuration). |

Example:

```
$ janitor audit --cloud my-cloud
              openstack-janitor findings
┏━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Detector            ┃ Type   ┃ ID        ┃ Name    ┃ Project ┃ Reason                       ┃
┡━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ unattached-volumes  │ volume │ a1b2c3d4… │ old-db  │ proj-1  │ volume is unattached         │
│                     │        │           │         │         │ (status=available)           │
└─────────────────────┴────────┴───────────┴─────────┴─────────┴──────────────────────────────┘
$ echo $?
1
```

The Detector column is left out when you run a single `-d`. Its value is the
name you pass to `janitor clean -d`.

`audit` exit codes, the same for every format, so it can run from cron or CI:

| Code | Meaning |
| --- | --- |
| 0 | No findings. |
| 1 | Findings were reported. |
| 2 | Unknown `--detector`, missing or invalid config file, or every detector disabled in config. |
| 3 | Connecting to the cloud or scanning it failed. |

## Detectors

| Name | Flags |
| --- | --- |
| `unattached-volumes` | Volumes in `available` status with no attachments. |
| `unattached-volumes-no-snapshots` | The subset of `unattached-volumes` that also has no snapshots. Cinder won't delete a volume that still has snapshots, so these are the ones that can actually be deleted. Useful for the unnamed volumes left behind after removing VM snapshots. |
| `unassociated-floating-ips` | Floating IPs not associated with any port. |
| `orphaned-ports` | Ports with no device owner and no device ID. Infrastructure ports (DHCP, routers, load balancer VIPs) always have one, so they are never flagged. A port created ahead of time and not yet attached will be. |
| `old-snapshots` | Volume snapshots older than 90 days. |
| `shutoff-instances` | Instances in `SHUTOFF` status not updated for 30 days. The Compute API has no "shut off since" field, so the age is a lower bound: the detector can miss an instance but never flags one too early. |
| `unused-security-groups` | Security groups attached to no port and not used as a `remote_group_id` by any rule. Each project's `default` group is skipped. |
| `orphan-snapshot-images` | Images whose `block_device_mapping` points at a volume snapshot that no longer exists. Includes hidden images. |
| `old-unused-images` | Private and shared images older than 180 days that nothing uses. An image is in use if a server boots from it, if it is a shelved server's snapshot (deleting it would destroy the server), or if another image names it as `kernel_id` or `ramdisk_id`. Volumes created from an image don't count. Public, community and protected images are never flagged. Shared images are flagged only when you can list every project's servers (admin), since another project might be using them. Includes hidden images. |

The 90, 30 and 180 day thresholds can be changed in
[configuration](#configuration). Age-based detectors skip resources with no
usable timestamp. `orphaned-ports` and `unused-security-groups` have no age
check, so they can flag something created seconds ago, such as a port in the
middle of provisioning.

## Cleaning

```sh
janitor clean -d unattached-volumes --dry-run         # preview only, deletes nothing
janitor clean -d unattached-volumes                   # preview, then prompt before deleting
janitor clean -d unattached-volumes --yes             # preview and delete without prompting
janitor clean -d unattached-volumes -e vol-0001 --yes # keep specific resource IDs
```

`clean` runs the detectors once, prints the plan, and then exits
(`--dry-run`), asks you to confirm (the default) or deletes straight away
(`-y`, `--yes`). What gets deleted is exactly the plan it printed. A later run
detects again from scratch.

| Option | Meaning |
| --- | --- |
| `-d`, `--detector` | Required, repeatable. `clean` will not run every detector at once. |
| `-e`, `--exclude` | Resource ID to keep. Repeatable. Takes IDs, not names. |
| `--dry-run`, `--dry` | Print the plan and exit. |
| `-y`, `--yes` | Delete without asking. Required when stdin is not a terminal, unless `--dry-run`. |
| `--min-age-days` | Don't delete anything younger than this. Overrides `[safety].min_age_days`. |
| `-c`, `--cloud`, `-C`, `--config` | As for `audit`. |

Things to know before you delete:

- An `--exclude` ID that matches no finding stops the run with an error, so a
  typo can't leave the resource you meant to protect unprotected.
- Deleting can create new findings. A deleted shutoff instance leaves its
  volumes unattached. Deleted snapshots orphan the images built from them, and
  a deleted volume-backed image leaves its volume snapshots behind
  (`old-unused-images` lists them under `snapshot_ids`). Read each new plan
  instead of looping `--yes`.
- Deletes are asynchronous. Success means OpenStack accepted the request. Run
  `janitor audit` afterwards to confirm.

### Keep marker and minimum age

Both are checked once, when the plan is built, and the result is shown in the
preview.

The keep marker is `janitor:keep` by default (change it with
`[safety].keep_marker`). A resource with that tag, or with a metadata or image
property key of that name, is never deleted and shows as `protected`. The
match is exact and case-sensitive, so `Janitor:Keep` does not count. No flag
overrides it. To unprotect a resource, remove the marker in the cloud, for
example `openstack server unset --tag janitor:keep <id>` or
`openstack volume unset --property janitor:keep <id>`.

With a minimum age set (`--min-age-days` or `[safety].min_age_days`), younger
resources show as `too-new` and are skipped. A resource with no usable creation
time is treated as too new whenever a minimum is set.

Adding the keep marker after the plan is printed does not save the resource.
Answer "no" or press Ctrl-C, then run `clean` again.

`clean` exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Dry run finished, confirmation declined, or every delete succeeded. |
| 1 | At least one resource was not deleted (the delete failed or the detector can't clean). The rest are still processed. |
| 2 | Missing or unknown `--detector`, missing or invalid config file, unmatched `--exclude` ID, negative `--min-age-days`, `--dry-run` with `--yes`, or a prompt needed without a terminal. |
| 3 | Connecting to the cloud or scanning it failed. |

`protected` and `too-new` resources don't affect the exit code.

## Configuration

`janitor` reads an optional `janitor.toml`. Without `-C`, it looks in
`$JANITOR_CONFIG`, then `./janitor.toml`, then
`$XDG_CONFIG_HOME/janitor/janitor.toml` (`~/.config/janitor/janitor.toml` by
default).

```toml
# janitor.toml
[detectors]
disabled = ["shutoff-instances"]          # detector names to skip (default: none)

[detectors.old-snapshots]
max_age_days = 30                          # default 90

[detectors.shutoff-instances]
max_age_days = 7                           # default 30

[detectors.old-unused-images]
max_age_days = 365                         # default 180

[clean]
exclude = ["vol-0001", "sg-0002"]          # standing keep-list, merged with -e

[safety]
keep_marker = "janitor:keep"               # default; see Cleaning
min_age_days = 7                           # default 0 (disabled)
```

Command-line flags win: `-d` runs a detector even if config disables it,
`-e` adds to `clean.exclude`, and `--min-age-days` replaces
`[safety].min_age_days`.

## Development

```sh
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
pytest
```

## License

Apache 2.0. See [LICENSE](LICENSE).
