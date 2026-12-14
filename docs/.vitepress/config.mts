import { defineConfig } from 'vitepress'

const repo = 'https://github.com/mr-mish/linux-mdm'

// The site is built from docs/. Pages at the old docs/*.md paths are short
// pointers kept for links from before the site; they are left out of it.
export default defineConfig({
  title: 'linux-mdm',
  description: 'Declarative device management for Linux laptops, VMs and Raspberry Pis',
  lang: 'en',
  // DOCS_BASE serves the site from a sub-path, e.g. /linux-mdm/ on GitHub Pages.
  base: process.env.DOCS_BASE || '/',
  cleanUrls: false,
  lastUpdated: false,
  srcExclude: ['DEMO.md', 'FLEET.md', 'LIFECYCLE.md', 'RESTRICTIONS.md', 'TENANTS.md', 'UPGRADE.md', 'USERS.md', 'COMPLIANCE.md'],
  // Links into the repository (examples, scripts, source) are absolute
  // GitHub URLs, so a dead link here is a real mistake.
  ignoreDeadLinks: [/^https?:\/\/localhost/],
  head: [['meta', { name: 'theme-color', content: '#3a5ccc' }]],
  markdown: {
    lineNumbers: false,
  },
  themeConfig: {
    siteTitle: 'linux-mdm docs',
    search: { provider: 'local' },
    outline: { level: [2, 3], label: 'On this page' },
    socialLinks: [{ icon: 'github', link: repo }],
    editLink: {
      pattern: `${repo}/edit/main/docs/:path`,
      text: 'Edit this page on GitHub',
    },
    footer: {
      message: 'Documents the code on main. Pages say when a feature is still in an open pull request.',
    },
    nav: [
      { text: 'Guide', link: '/guide/introduction', activeMatch: '/guide/' },
      { text: 'Install', link: '/install/server', activeMatch: '/install/' },
      { text: 'Manage', link: '/configuration/profiles', activeMatch: '/(configuration|automation|devices|people)/' },
      { text: 'Security', link: '/security/trust-model', activeMatch: '/security/' },
      { text: 'Reference', link: '/reference/restrictions', activeMatch: '/reference/' },
    ],
    sidebar: [
      {
        text: 'Getting started',
        items: [
          { text: 'Introduction', link: '/guide/introduction' },
          { text: 'Architecture', link: '/guide/architecture' },
          { text: 'Quick start (local)', link: '/guide/quick-start' },
          { text: 'Concepts and glossary', link: '/guide/concepts' },
        ],
      },
      {
        text: 'Install and operate',
        items: [
          { text: 'Install the server', link: '/install/server' },
          { text: 'Server configuration', link: '/install/configuration' },
          { text: 'Set up a fleet', link: '/install/fleet' },
          { text: 'Upgrade and roll back', link: '/install/upgrade' },
          { text: 'mdmctl', link: '/install/mdmctl' },
        ],
      },
      {
        text: 'Devices',
        items: [
          { text: 'Enrollment', link: '/devices/enrollment' },
          { text: 'The agent', link: '/devices/agent' },
          { text: 'Inventory', link: '/devices/inventory' },
          { text: 'Remote commands', link: '/devices/remote-commands' },
          { text: 'Agent version updates', link: '/devices/agent-updates' },
        ],
      },
      {
        text: 'Configuration',
        items: [
          { text: 'Profiles', link: '/configuration/profiles' },
          { text: 'Restrictions catalog', link: '/configuration/restrictions' },
          { text: 'Package repositories', link: '/configuration/repositories' },
          { text: 'Custom settings', link: '/configuration/custom-settings' },
          { text: 'Groups and scope', link: '/configuration/groups' },
          { text: 'Extension attributes', link: '/configuration/extension-attributes' },
        ],
      },
      {
        text: 'Automation',
        items: [
          { text: 'Scripts', link: '/automation/scripts' },
          { text: 'Policies', link: '/automation/policies' },
          { text: 'Self Service (in review)', link: '/automation/self-service' },
        ],
      },
      {
        text: 'People',
        items: [
          { text: 'Users and roles', link: '/people/users' },
          { text: 'Okta SCIM', link: '/people/okta-scim' },
          { text: 'Device and user lifecycles', link: '/people/lifecycle' },
          { text: 'Assignments and pre-staging', link: '/people/assignments' },
        ],
      },
      {
        text: 'Security',
        items: [
          { text: 'Trust model', link: '/security/trust-model' },
          { text: 'Signing keys', link: '/security/signing-keys' },
          { text: 'Post-quantum and FIPS', link: '/security/post-quantum' },
          { text: 'CNSA 2.0 and FIPS compliance', link: '/security/compliance' },
        ],
      },
      {
        text: 'Operations',
        items: [
          { text: 'Multi-tenancy (mdm-control)', link: '/operations/multi-tenancy' },
          { text: 'Console tour', link: '/operations/console' },
          { text: 'Demo script', link: '/operations/demo' },
          { text: 'Troubleshooting', link: '/operations/troubleshooting' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Restriction settings', link: '/reference/restrictions' },
          { text: 'YAML formats', link: '/reference/yaml' },
          { text: 'Admin API', link: '/reference/api' },
          { text: 'Ports, files and paths', link: '/reference/files' },
          { text: 'Writing these docs', link: '/reference/contributing' },
        ],
      },
    ],
  },
})
