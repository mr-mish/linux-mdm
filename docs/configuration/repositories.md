# Package repositories

The `software.repositories` domain controls where devices install software from: APT sources on Ubuntu, Debian and Raspberry Pi OS, and dnf `.repo` files on Fedora and RHEL. Each device uses only the part of the profile for its own distro family, so one profile can cover a mixed fleet. Needs agent 0.11.0 or newer. Full setting list: [reference](../reference/restrictions.md#software-repositories).

## What the agent writes

| Family | Repository file | Signing key |
| --- | --- | --- |
| APT | `/etc/apt/sources.list.d/linux-mdm-NAME.sources` (deb822 format) | `/etc/apt/keyrings/…`, referenced with `Signed-By`, or an existing keyring via `signed_by` |
| dnf | `/etc/yum.repos.d/linux-mdm-ID.repo` | `/etc/pki/rpm-gpg/…`, or a `gpgkey_url` |

`{codename}` in APT suites becomes each device's release name (`noble`, `jammy`, `bookworm`), so one entry serves every Debian-family release. `$releasever` and `$basearch` work in dnf URLs as usual.

Before overwriting or removing anything, the agent records the original in `/var/lib/linux-mdm-settings/repositories.json`, outside its own state directory, so a re-enroll can't lose it. When an entry or the whole profile goes away, or the device is retired, the profile's repositories and keys are removed and every file it removed or overwrote comes back.

## Safety net

After changing the list, the agent runs `apt-get update` or `dnf makecache`. If the package manager rejects the new list (a typo in a URL, a wrong key, an unreachable mirror), the agent puts the previous list back and reports `failed` with apt's or dnf's own error. Devices never end up with a broken package list from a profile.

## Three ways to use it

### Add your own repositories

The default. Everything already on the device stays.

```yaml
name: repositories
enforcement: remediate
assign_to: all
declarations:
  - domain: software.repositories
    settings:
      apt:
        - name: company
          url: https://apt.example.com/ubuntu
          suites: "{codename}"
          components: main
          key: |
            -----BEGIN PGP PUBLIC KEY BLOCK-----
            ...
            -----END PGP PUBLIC KEY BLOCK-----
      dnf:
        - id: company
          name: Company packages
          baseurl: https://rpm.example.com/fedora/$releasever/$basearch
          gpgkey_url: https://rpm.example.com/RPM-GPG-KEY-company
          options:
            priority: 10
```

### Remove repositories users added

`remove` takes away existing files in `sources.list.d` or `yum.repos.d` by name or pattern, on every device:

```yaml
      remove:
        - google-chrome.list
        - docker*
```

They come back if you take them off the list or remove the profile.

### Allow only approved repositories

`replace_existing: true` leaves only the profile's repositories, for each family the profile lists repositories for: `/etc/apt/sources.list` is emptied, and every other file in `sources.list.d` or `yum.repos.d` is taken away (and kept, to put back later). **Include the distro's own repositories**, or devices stop getting updates:

```yaml
      replace_existing: true
      apt:
        - name: ubuntu
          url: http://archive.ubuntu.com/ubuntu
          suites: "{codename} {codename}-updates {codename}-security"
          components: main restricted universe multiverse
          signed_by: /usr/share/keyrings/ubuntu-archive-keyring.gpg
        - name: company
          url: https://apt.example.com/ubuntu
          suites: "{codename}"
          components: main
          key: |
            -----BEGIN PGP PUBLIC KEY BLOCK-----
            ...
```

A device whose family has no repositories in the profile is left alone, so an APT-only profile never empties a Fedora device. Scope a replacing profile with a smart group on `os.id` when your fleet mixes Ubuntu and Debian, since their archive URLs differ.

## Rules the server checks

- APT entries need `url`, `suites` and `components` (unless a suite ends in `/`, a flat repository), and at most one of `key` and `signed_by`.
- dnf entries need an `id` (letters, digits, `.`, `_`, `:`, `-`), one of `baseurl`, `metalink` or `mirrorlist`, and with signature checks on (the default) a `key` or `gpgkey_url`. `options` can set any other `.repo` option except the ones that have their own setting.
- `remove` takes file names such as `google-chrome.list` or `docker-ce.repo`, not paths.
- At most 50 repositories per family.

## Know-how

- **Deleting an entry deletes it from every device**, on the next reconcile. That is also how to retire a repository fleet-wide.
- **Pair with packages.** A policy or `packages.required` can install from the new repository; the repository profile must reach the device first. If both arrive in one bundle the agent applies domains in a stable order, and a package that fails the first time is retried at the next reconcile.
- **Pinning.** For APT pinning (preferences), use [custom settings](./custom-settings.md) to write `/etc/apt/preferences.d/…`; for dnf, set `priority` in `options`.
- **Mirrors for Pis.** Raspberry Pi OS adds its own archive (`archive.raspberrypi.com`) next to Debian's. When replacing, give Pis their own profile, scoped by a static group of Pis or a smart group on `os.arch` or the hostname.
