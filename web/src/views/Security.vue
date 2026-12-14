<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, type CryptoProfile, type DeviceSecurity, type SecurityView } from '../api'
import { isAdmin } from '../session'
import { ago } from '../format'
import ConfirmDialog from '../components/ConfirmDialog.vue'

const view = ref<SecurityView | null>(null)
const error = ref('')
const loading = ref(true)
const draft = ref<CryptoProfile>('compatible')
const saving = ref(false)
const confirming = ref(false)
const notice = ref('')

async function load() {
  try {
    view.value = await api.security()
    draft.value = view.value.profile
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    loading.value = false
  }
}
onMounted(load)

const pct = computed(() => (view.value && view.value.total ? Math.round((100 * view.value.compliant) / view.value.total) : 0))
const shortfall = computed(() => view.value?.devices.filter((d) => d.gaps.length > 0) ?? [])
const ready = computed(() => (view.value?.server.missing.length ?? 1) === 0)
const dirty = computed(() => view.value !== null && draft.value !== view.value.profile)

function save() {
  if (draft.value === 'cnsa2') confirming.value = true
  else apply()
}
async function apply() {
  confirming.value = false
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    await api.putCrypto(draft.value)
    await load()
    notice.value = draft.value === 'cnsa2' ? 'CNSA 2.0 is now enforced. Devices that fall short were disconnected and are refused until they meet it.' : 'All devices may connect again.'
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    saving.value = false
  }
}

const group = (d: DeviceSecurity) => d.crypto.tls_group || '—'
const pqGroup = (d: DeviceSecurity) => d.crypto.tls_group === 'SecP384r1MLKEM1024' || d.crypto.tls_group === 'MLKEM1024'
const isPQ = (alg?: string) => alg === 'ML-DSA-87'
</script>

<template>
  <div class="page-head">
    <h1>Security</h1>
  </div>
  <p class="muted" style="margin-top: -6px">How the server and every device are protected against a quantum attacker, measured against the NSA's CNSA 2.0 suite: ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384, run in a FIPS 140-3 validated module.</p>
  <div v-if="error" class="error">{{ error }}</div>
  <div v-if="notice" class="notice">{{ notice }}</div>
  <div v-if="loading" class="card empty">Loading…</div>

  <template v-else-if="view">
    <div class="grid2">
      <div class="card">
        <h2>Fleet</h2>
        <div class="big">{{ view.compliant }} <span class="muted">of {{ view.total }}</span></div>
        <div class="muted">devices meet CNSA 2.0 on their last connection</div>
        <div class="meter" role="meter" :aria-valuenow="pct" aria-valuemin="0" aria-valuemax="100" :aria-label="`${pct}% of devices meet CNSA 2.0`">
          <span :style="{ width: pct + '%' }" />
        </div>
      </div>
      <div class="card">
        <h2>Server</h2>
        <dl class="kv">
          <dt>Crypto module</dt>
          <dd>
            <span class="mono">Go Cryptographic Module {{ view.server.fips.module }}</span>
            <span v-if="view.server.fips.enabled" class="badge ok">FIPS 140-3 mode</span>
            <span v-else class="badge warn">FIPS mode off</span>
          </dd>
          <dt>Device CA</dt>
          <dd>
            <template v-if="view.server.pq_ca"><span class="mono" :title="view.server.pq_ca_sha384">ML-DSA-87 · {{ view.server.pq_ca_sha384?.slice(0, 16) }}…</span> <span class="badge ok">post-quantum</span></template>
            <template v-else><span class="mono">ECDSA P-256 only</span> <span class="badge warn">classical</span></template>
          </dd>
          <dt>Profile signing</dt>
          <dd>
            <template v-if="view.server.pq_signing"><span class="mono">Ed25519 + ML-DSA-87 (root {{ view.server.pq_root_key_id }})</span> <span class="badge ok">post-quantum</span></template>
            <template v-else><span class="mono">Ed25519 only</span> <span class="badge warn" title="Run mdmctl keys pq-init on the server (docs/UPGRADE.md).">classical</span></template>
          </dd>
        </dl>
      </div>
    </div>

    <div class="card">
      <h2>Crypto profile</h2>
      <label class="check">
        <input v-model="draft" type="radio" value="compatible" :disabled="!isAdmin" />
        <span>Compatible<span class="help" style="display: block">Every enrolled device may connect. This page shows how far each one is from CNSA 2.0. Agents from 0.15.0 move to ML-DSA-87 on their own.</span></span>
      </label>
      <label class="check">
        <input v-model="draft" type="radio" value="cnsa2" :disabled="!isAdmin || !ready" />
        <span>CNSA 2.0 only<span class="help" style="display: block">Only devices that meet CNSA 2.0 can connect: an ML-KEM-1024 key exchange, ML-DSA-87 certificates in both directions, the ML-DSA-87 root pinned for profiles, and the agent in FIPS 140-3 mode. A device whose certificate is all it lacks re-keys and gets in. The others are refused, so they get no profiles or commands, until they meet it or you switch back.</span></span>
      </label>
      <div v-if="!ready" class="notice">
        The server can't enforce CNSA 2.0 yet:
        <ul style="margin: 4px 0 0"><li v-for="m in view.server.missing" :key="m">{{ m }}</li></ul>
      </div>
      <div v-if="isAdmin" class="row" style="margin: 8px 0 0">
        <button class="primary" :disabled="!dirty || saving" @click="save">Save profile</button>
        <button v-if="dirty" @click="draft = view.profile">Undo</button>
      </div>
    </div>

    <div class="card table-wrap" style="padding: 4px 6px">
      <table>
        <thead><tr><th>Device</th><th>Key exchange</th><th>Certificates</th><th>Profile signing</th><th>Crypto module</th><th>CNSA 2.0</th></tr></thead>
        <tbody>
          <tr v-for="d in view.devices" :key="d.id">
            <td>
              <RouterLink :to="`/devices/${d.id}`">{{ d.hostname || d.id }}</RouterLink>
              <div class="muted small">agent {{ d.agent_version || '?' }} · <span :class="d.online ? '' : 'muted'">{{ d.online ? 'online' : d.crypto.seen_at ? 'seen ' + ago(d.crypto.seen_at) : 'never connected' }}</span></div>
            </td>
            <td><span class="mono small">{{ group(d) }}</span> <span v-if="d.crypto.seen_at" :class="['badge', pqGroup(d) ? 'ok' : 'warn']">{{ pqGroup(d) ? 'ML-KEM-1024' : 'not ML-KEM-1024' }}</span></td>
            <td class="small">
              <div>device <span :class="['mono', isPQ(d.crypto.cert_algorithm) ? '' : 'warn-text']">{{ d.crypto.cert_algorithm || '—' }}</span></div>
              <div>server <span :class="['mono', isPQ(d.crypto.server_cert_algorithm) ? '' : 'warn-text']">{{ d.crypto.server_cert_algorithm || '—' }}</span></div>
            </td>
            <td class="small"><span :class="d.crypto.pq_root_key_id ? '' : 'warn-text'">{{ d.crypto.pq_root_key_id ? 'Ed25519 + ML-DSA-87' : 'Ed25519 only' }}</span></td>
            <td class="small"><span :class="d.crypto.fips_mode ? '' : 'warn-text'">{{ d.crypto.fips_mode ? 'FIPS ' + (d.crypto.fips_module || '') : d.crypto.fips_module ? 'FIPS mode off' : '—' }}</span></td>
            <td>
              <span v-if="!d.gaps.length" class="badge ok">meets</span>
              <template v-else>
                <span :class="['badge', view.profile === 'cnsa2' ? 'bad' : 'warn']">{{ view.profile === 'cnsa2' ? 'refused' : 'falls short' }}</span>
                <ul class="gaps small muted"><li v-for="g in d.gaps" :key="g">{{ g }}</li></ul>
              </template>
            </td>
          </tr>
          <tr v-if="!view.devices.length"><td colspan="6" class="empty">No enrolled devices yet.</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>Known limits</h2>
      <ul class="small" style="margin: 0; padding-left: 18px">
        <li>Device connections use TLS 1.3 with AES-128-GCM. In FIPS mode Go always picks it and it can't be configured (golang/go#29349). NIST still counts AES-128 as quantum-safe, but CNSA 2.0 asks for AES-256. Everything stored at rest uses AES-256 or SHA-512.</li>
        <li>Enrollment strings pin the ML-DSA-87 device CA with SHA-384. The enrollment connection itself is authenticated by the ECDSA CA.</li>
        <li>Browsers using this console negotiate X25519MLKEM768 where they support it, and get the server's ECDSA certificate. The CNSA 2.0 profile applies to devices only.</li>
        <li>This page describes the algorithms in use. It is not a certification: linux-mdm uses a FIPS 140-3 validated module (CMVP #5581) but is not a validated or NIAP-evaluated product itself.</li>
      </ul>
    </div>
  </template>

  <ConfirmDialog v-if="confirming" title="Enforce CNSA 2.0?" confirm-label="Enforce CNSA 2.0" danger :busy="saving" @confirm="apply" @cancel="confirming = false">
    <p v-if="shortfall.length" style="margin: 0">
      {{ shortfall.length }} of {{ view?.total }} devices fall short on their last connection. They will be disconnected and get no profiles or commands until they meet CNSA 2.0. Devices whose certificate is all they lack re-key on their own and get back in.
    </p>
    <p v-else style="margin: 0">Every device meets CNSA 2.0 today. From now on, a device that falls short is refused.</p>
  </ConfirmDialog>
</template>

<style scoped>
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; margin-bottom: 16px; }
.grid2 .card { margin: 0; }
.big { font-size: 30px; font-weight: 650; line-height: 1.2; }
.big .muted { font-size: 18px; font-weight: 500; }
.meter { height: 8px; border-radius: 999px; background: var(--idle-bg); margin-top: 12px; overflow: hidden; }
.meter span { display: block; height: 100%; background: var(--ok); border-radius: 999px; }
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 6px 14px; margin: 0; }
.kv dt { color: var(--muted, #666); }
.kv dd { margin: 0; display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
.warn-text { color: var(--warn); }
td .mono, td.small { white-space: nowrap; }
.gaps { white-space: normal; margin: 4px 0 0; padding-left: 16px; }
</style>
