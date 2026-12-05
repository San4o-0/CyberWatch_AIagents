import { createRouter, createWebHistory } from 'vue-router'

import { auth } from '../auth'
import AuditView from '../views/AuditView.vue'
import ChatView from '../views/ChatView.vue'
import HistoryView from '../views/HistoryView.vue'
import LabView from '../views/LabView.vue'
import LoginView from '../views/LoginView.vue'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'chat', component: ChatView, meta: { requiresAuth: true } },
    { path: '/audit', name: 'audit', component: AuditView, meta: { requiresAuth: true } },
    { path: '/lab', name: 'lab', component: LabView, meta: { requiresAuth: true } },
    { path: '/history', name: 'history', component: HistoryView, meta: { requiresAuth: true } },
    { path: '/login', name: 'login', component: LoginView },
  ],
})

router.beforeEach((to) => {
  if (to.meta.requiresAuth && !auth.isAuthenticated.value) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }
  if (to.name === 'login' && auth.isAuthenticated.value) {
    return { name: 'chat' }
  }
  return true
})
