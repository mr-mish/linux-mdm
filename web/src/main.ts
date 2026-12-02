import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import Fleet from './views/Fleet.vue'
import DeviceView from './views/Device.vue'
import Profiles from './views/Profiles.vue'
import Audit from './views/Audit.vue'
import ProfileEditor from './views/ProfileEditor.vue'
import './style.css'

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/', redirect: '/devices' },
    { path: '/devices', component: Fleet },
    { path: '/devices/:id', component: DeviceView, props: true },
    { path: '/profiles', component: Profiles },
    { path: '/profiles/new', component: ProfileEditor },
    { path: '/profiles/edit/:name', component: ProfileEditor, props: true },
    { path: '/audit', component: Audit },
  ],
})

createApp(App).use(router).mount('#app')
