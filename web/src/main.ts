import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import Fleet from './views/Fleet.vue'
import DeviceView from './views/Device.vue'
import Profiles from './views/Profiles.vue'
import Audit from './views/Audit.vue'
import ProfileEditor from './views/ProfileEditor.vue'
import Groups from './views/Groups.vue'
import GroupEditor from './views/GroupEditor.vue'
import Attributes from './views/Attributes.vue'
import AttributeEditor from './views/AttributeEditor.vue'
import Scripts from './views/Scripts.vue'
import ScriptEditor from './views/ScriptEditor.vue'
import Policies from './views/Policies.vue'
import PolicyEditor from './views/PolicyEditor.vue'
import Users from './views/Users.vue'
import UserEditor from './views/UserEditor.vue'
import Account from './views/Account.vue'
import Lifecycle from './views/Lifecycle.vue'
import Security from './views/Security.vue'
import { inviteToken } from './session'
import './style.css'

const invite = location.hash.match(/^#\/invite\/([A-Za-z0-9_-]+)/)
if (invite) inviteToken.value = invite[1]

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/', redirect: '/devices' },
    { path: '/devices', component: Fleet },
    { path: '/devices/:id', component: DeviceView, props: true },
    { path: '/profiles', component: Profiles },
    { path: '/profiles/new', component: ProfileEditor },
    { path: '/profiles/edit/:name', component: ProfileEditor, props: true },
    { path: '/groups', component: Groups },
    { path: '/groups/new', component: GroupEditor },
    { path: '/groups/edit/:name', component: GroupEditor, props: true },
    { path: '/attributes', component: Attributes },
    { path: '/attributes/new', component: AttributeEditor },
    { path: '/attributes/edit/:name', component: AttributeEditor, props: true },
    { path: '/policies', component: Policies },
    { path: '/policies/new', component: PolicyEditor },
    { path: '/policies/edit/:name', component: PolicyEditor, props: true },
    { path: '/scripts', component: Scripts },
    { path: '/scripts/new', component: ScriptEditor },
    { path: '/scripts/edit/:name', component: ScriptEditor, props: true },
    { path: '/users', component: Users },
    { path: '/users/new', component: UserEditor },
    { path: '/users/:id', component: UserEditor, props: true },
    { path: '/account', component: Account },
    { path: '/lifecycle', component: Lifecycle },
    { path: '/security', component: Security },
    { path: '/invite/:token', redirect: '/devices' },
    { path: '/audit', component: Audit },
  ],
})

createApp(App).use(router).mount('#app')
