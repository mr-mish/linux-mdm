---
layout: home

hero:
  name: linux-mdm
  text: Device management for Linux
  tagline: Declare how laptops, VMs and Raspberry Pis on Ubuntu, Debian, Raspberry Pi OS and Fedora should be. Every device enforces it, reports back and can be acted on remotely.
  actions:
    - theme: brand
      text: Introduction
      link: /guide/introduction
    - theme: alt
      text: Install the server
      link: /install/server
    - theme: alt
      text: Restriction reference
      link: /reference/restrictions

features:
  - title: Declarative profiles
    details: 17 restriction domains, from firewall and SSH hardening to package repositories and custom files. Build them in the console or upload YAML. Devices enforce them offline too.
    link: /configuration/profiles
  - title: Jamf-style automation
    details: Static and smart groups, extension attributes, a script library and policies with triggers, frequencies, retries, limits and $1 to $11 arguments.
    link: /automation/policies
  - title: Live, signed control
    details: Each device holds a mutual-TLS WebSocket to the server. Changes and remote commands arrive in seconds, signed by a key whose root never touches the server.
    link: /guide/architecture
  - title: People and lifecycles
    details: Users and roles, Okta SCIM, invites, pre-staging, Lost mode, CSV assignments and an offboarding rule for leavers.
    link: /people/lifecycle
  - title: Post-quantum and FIPS
    details: ML-KEM-1024 key exchange, ML-DSA-87 certificates and hybrid signing, built on the FIPS 140-3 validated Go Cryptographic Module.
    link: /security/post-quantum
  - title: Easy to run
    details: One Docker Compose stack, one-command device installs, agents that update themselves and a server upgrade script with backup and rollback.
    link: /install/upgrade
---

## Where to start

| You want to | Read |
| --- | --- |
| Understand what linux-mdm is and how it fits together | [Introduction](./guide/introduction.md), then [Architecture](./guide/architecture.md) |
| Try it on your laptop in ten minutes | [Quick start](./guide/quick-start.md) |
| Run it for real on a server and enroll devices | [Install the server](./install/server.md), then [Set up a fleet](./install/fleet.md) |
| Lock down devices | [Profiles](./configuration/profiles.md) and the [restriction reference](./reference/restrictions.md) |
| Run scripts and maintenance | [Scripts](./automation/scripts.md) and [Policies](./automation/policies.md) |
| Connect Okta and manage leavers | [Okta SCIM](./people/okta-scim.md) and [Lifecycles](./people/lifecycle.md) |
| Answer a security questionnaire | [Trust model](./security/trust-model.md) and [Post-quantum and FIPS](./security/post-quantum.md) |
| Fix something | [Troubleshooting](./operations/troubleshooting.md) |

::: info What these docs cover
These pages describe the code on the `main` branch, version **0.15.0**. Two features are written up ahead of time because their pull requests are still open: [Self Service](./automation/self-service.md) (PR #11) and the console Security page with the CNSA 2.0 crypto profile (PR #21, see [Post-quantum and FIPS](./security/post-quantum.md#coming-with-pr-21)). Each says so at the top.
:::
